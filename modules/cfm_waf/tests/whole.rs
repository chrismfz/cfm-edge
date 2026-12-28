//! `"scope": "whole"`: the body through `cfm_body`'s scanner and the search, as
//! the module feeds them.
use std::cell::RefCell;
use std::rc::Rc;

use cfm_body::markers::Needles;
use cfm_body::{Encoding, Facts, Limits, Policy, Scanner, Tap};
use cfm_waf::{form, Body, BodyStatus, Hit, Part, Request, RuleSet, Whole};

const MP: &[u8] = b"multipart/form-data; boundary=b";
const UE: &[u8] = b"application/x-www-form-urlencoded";

fn needles() -> &'static Needles {
    static N: std::sync::OnceLock<Needles> = std::sync::OnceLock::new();
    N.get_or_init(Needles::new)
}

/// As the module sets them: every file is read.
fn limits() -> Limits {
    Limits {
        php_max_file_uploads: Limits::ALL_FILES,
        ..Limits::default()
    }
}

fn load(window: usize, rules: &[&str]) -> RuleSet {
    let f = format!(
        r#"{{"version": 1, "window": {window}, "rules": [{}]}}"#,
        rules.join(",")
    );
    let s = RuleSet::load(f.as_bytes());
    assert!(
        s.error.is_none() && s.not_loaded.is_empty(),
        "{}",
        s.summary()
    );
    s
}

/// `{"id": …}` of a rule on one target.
fn on(id: u32, t: &str, ops: &str) -> String {
    format!(
        r#"{{"id": {id}, "tag": "T{id}", "scope": "whole", "where": [{t}], "tf": ["lowercase"], "match": [{ops}]}}"#
    )
}

fn pm(n: &str) -> String {
    format!(r#"{{"op": "pm", "v": ["{n}"]}}"#)
}

struct Seen {
    hits: Vec<Hit>,
    nr: Vec<u32>,
    line: String,
    facts: Facts,
}

/// As ngx_cfm does it: `body` in chunks of at most `n` bytes. `budget` for the
/// other rules; `off`: without the scanner.
fn run_as(set: &RuleSet, ct: &[u8], body: &[u8], n: usize, budget: usize, off: bool) -> Seen {
    let headers: &[(&[u8], &[u8])] = &[(b"Content-Type", ct)];
    let needs = set.needs(b"POST", headers);
    let whole = Whole::new(set, b"POST", headers).map(|w| Rc::new(RefCell::new(w)));
    let mut s =
        Scanner::new(needles(), ct, limits(), Policy::default()).with_ranges(needs.capture as u64);
    if let Some(w) = whole.as_ref().filter(|w| w.borrow().parts() && !off) {
        let w = w.clone();
        s = s.with_tap(move |t| match t {
            Tap::Part {
                inside,
                file,
                name,
                class,
            } => w.borrow_mut().part(inside, file, name, class.name()),
            Tap::Bytes { inside, at, bytes } => w.borrow_mut().bytes(inside, at, bytes),
        });
    }
    for c in body.chunks(n) {
        s.feed(c);
        if let Some(w) = &whole {
            w.borrow_mut().raw(c);
        }
    }
    let facts = s.finish();
    if let Some(w) = &whole {
        w.borrow_mut().finish();
    }
    let parts: Vec<Part> = facts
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
    let whole = whole.as_ref().map(|w| w.borrow());
    let req = Request {
        method: b"POST",
        headers,
        raw: &body[..body.len().min(needs.capture)],
        body_len: body.len() as u64,
        body: match facts.enc {
            _ if off => Body::Unread,
            Encoding::Multipart if facts.glued => Body::SomeParts(&parts),
            Encoding::Multipart => Body::Parts(&parts),
            Encoding::Urlencoded => Body::Form,
            Encoding::Raw => Body::Other,
        },
        body_status: BodyStatus::Ok,
        whole: whole.as_deref(),
    };
    let (hits, nr) = set.eval_within(&req, budget);
    let line = set.line(&req);
    drop(parts);
    Seen {
        hits,
        nr,
        line,
        facts,
    }
}

fn run(set: &RuleSet, ct: &[u8], body: &[u8], n: usize) -> Seen {
    run_as(set, ct, body, n, cfm_waf::BUDGET, false)
}

fn tokens(set: &RuleSet, ct: &[u8], body: &[u8]) -> String {
    let a = run(set, ct, body, usize::MAX);
    for n in [1, 2, 3, 7, 64, 1000] {
        assert_eq!(run(set, ct, body, n).line, a.line, "chunks of {n}");
    }
    let (_, t) = a.line.split_once(" done=1").unwrap();
    t.trim_start().to_string()
}

fn part(head: &str, content: &[u8]) -> Vec<u8> {
    [
        format!("--b\r\nContent-Disposition: form-data; {head}\r\n\r\n").as_bytes(),
        content,
        b"\r\n",
    ]
    .concat()
}

fn end_of(b: &[u8], n: &[u8]) -> usize {
    b.windows(n.len()).position(|w| w == n).unwrap() + n.len()
}

#[test]
fn what_it_takes_to_load() {
    let raw = r#""where": [{"t": "raw"}], "tf": ["lowercase"]"#;
    let pm5 = r#""match": [{"op": "pm", "v": ["abcde"]}]"#;
    for (rule, why) in [
        (
            format!(r#""scope": "window", {raw}, {pm5}"#),
            "scope: unknown window",
        ),
        (
            format!(r#""scope": 1, {raw}, {pm5}"#),
            "scope: expected a string",
        ),
        (
            format!(r#""scope": "whole", "head": 9, {raw}, {pm5}"#),
            "no head and no raw_max",
        ),
        (
            format!(
                r#""scope": "whole", "raw_max": 9, "where": [{{"t": "file"}}], "tf": ["lowercase"], {pm5}"#
            ),
            "no head and no raw_max",
        ),
        (
            format!(r#""scope": "whole", "multi": true, {raw}, {pm5}"#),
            "no multi",
        ),
        (
            format!(r#""scope": "whole", "where": [{{"t": "raw"}}], {pm5}"#),
            "needs lowercase",
        ),
        (
            format!(
                r#""scope": "whole", "where": [{{"t": "raw"}}], "tf": ["lowercase", "remove_nulls"], {pm5}"#
            ),
            "needs lowercase, and no other",
        ),
        (
            format!(
                r#""scope": "whole", "where": [{{"t": "raw"}}, {{"t": "raw_head"}}], "tf": ["lowercase"], {pm5}"#
            ),
            "only for raw, file and field",
        ),
        (
            format!(
                r#""scope": "whole", "where": [{{"t": "field", "part": "name"}}], "tf": ["lowercase"], {pm5}"#
            ),
            "only for raw, file and field",
        ),
        (
            format!(
                r#""scope": "whole", {raw}, "match": [{{"op": "pm", "v": ["abcde", "abcd"]}}]"#
            ),
            "at least 5",
        ),
        (
            format!(r#""scope": "whole", {raw}, "match": [{{"op": "pm", "v": ["abcdE"]}}]"#),
            "upper-case",
        ),
        (
            format!(
                r#""scope": "whole", {raw}, "match": [{{"op": "pm", "v": ["abcde"], "negate": true}}]"#
            ),
            "no negate",
        ),
        (
            format!(r#""scope": "whole", {raw}, "match": [{{"op": "rx", "v": "abcde"}}]"#),
            "only pm and pm_all",
        ),
        (
            format!(
                r#""scope": "whole", {raw}, {pm5}, "all_of": [{{"scope": "whole", {raw}, {pm5}}}]"#
            ),
            "not in all_of",
        ),
    ] {
        let f = format!(r#"{{"version": 1, "rules": [{{"id": 9, "tag": "X", {rule}}}]}}"#);
        let s = RuleSet::load(f.as_bytes());
        assert!(s.error.is_none(), "{:?} {rule}", s.error);
        assert_eq!(s.not_loaded.len(), 1, "{rule}");
        assert!(
            s.not_loaded[0].1.contains(why),
            "{:?}: {rule}",
            s.not_loaded
        );
    }
    // `php` changes nothing, a negate that does not negate either
    load(
        99,
        &[
            r#"{"id": 9, "tag": "X", "scope": "whole", "where": [{"t": "raw"}], "tf": ["php", "lowercase"],
             "match": [{"op": "pm", "v": "abcde", "negate": false}]}"#,
        ],
    );
}

#[test]
fn what_a_file_may_search_for() {
    let not_loaded = |rules: &[String]| {
        let f = format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(","));
        let s = RuleSet::load(f.as_bytes());
        assert!(s.error.is_none(), "{:?}", s.error);
        s.not_loaded
            .into_iter()
            .map(|(id, w)| format!("{id}: {w}"))
            .collect::<Vec<_>>()
    };
    let raw = r#"{"t": "raw"}"#;
    // 16 KB of needles, each 32 bytes: 512, and no more; parts count too
    let n = |i: usize| pm(&format!("{i:032}"));
    let mut rules: Vec<String> = (0..511).map(|i| on(1 + i as u32, raw, &n(i))).collect();
    rules.push(on(700, r#"{"t": "file"}, {"t": "field"}"#, &n(700)));
    assert_eq!(not_loaded(&rules), [""; 0]);
    rules.push(on(800, raw, &n(800)));
    let v = not_loaded(&rules);
    assert!(
        v.len() == 1 && v[0].starts_with("800: scope whole: the file's needles pass"),
        "{v:?}"
    );
    // needles that end in each other, across rules: 32, whatever their order
    let a = |i: u32| on(i, raw, &pm(&"a".repeat(4 + i as usize)));
    let up: Vec<String> = (1..=32).map(a).collect();
    assert_eq!(not_loaded(&up), [""; 0]);
    for order in [(1..=33).collect::<Vec<u32>>(), (1..=33).rev().collect()] {
        let v = not_loaded(&order.iter().map(|&i| a(i)).collect::<Vec<_>>());
        assert!(
            v.len() == 1 && v[0].contains("more than 32 needles end at one byte"),
            "{v:?}"
        );
    }
    // the same needle for each of a rule's targets counts for each
    let two = r#"{"t": "file"}, {"t": "field"}"#;
    let same: Vec<String> = (1..=16).map(|i| on(i, two, &pm("<?php"))).collect();
    assert_eq!(not_loaded(&same), [""; 0]);
    let more: Vec<String> = (1..=17).map(|i| on(i, two, &pm("<?php"))).collect();
    assert_eq!(not_loaded(&more).len(), 1);
    // 1024 targets
    let n = |i: usize| on(1 + i as u32, two, &pm(&format!("{i:05}")));
    let mut rules: Vec<String> = (0..512).map(n).collect();
    assert_eq!(not_loaded(&rules), [""; 0]);
    rules.push(on(600, raw, &pm("needle")));
    assert_eq!(
        not_loaded(&rules),
        ["600: scope whole: the file's rules pass 1024 targets"]
    );
    // a rule that is left out, for whatever, takes nothing from the next
    let two_raw = r#"{"t": "raw"}, {"t": "file"}"#;
    let many = |from: usize, n: usize| {
        let v: Vec<String> = (from..from + n).map(|i| format!("\"{i:032}\"")).collect();
        format!(r#"{{"op": "pm", "v": [{}]}}"#, v.join(","))
    };
    let v = not_loaded(&[on(1, two_raw, &many(0, 300)), on(2, raw, &many(300, 512))]);
    assert!(v.len() == 1 && v[0].starts_with("1: "), "{v:?}");
    let class = on(1, raw, &many(0, 512)).replacen('{', r#"{"when": {"class": ["x"]}, "#, 1);
    let v = not_loaded(&[class, on(2, raw, &many(0, 512)), on(2, raw, &many(0, 512))]);
    assert!(v.len() == 2 && v[1] == "2: repeated id", "{v:?}");
    let nested = |id: u32, from: usize, to: usize| {
        let v: Vec<String> = (from..to)
            .map(|i| format!("\"{}\"", "a".repeat(i)))
            .collect();
        on(
            id,
            raw,
            &format!(r#"{{"op": "pm", "v": [{}]}}"#, v.join(",")),
        )
    };
    let v = not_loaded(&[
        nested(1, 25, 37),
        nested(2, 5, 36),
        nested(3, 5, 25),
        nested(4, 5, 6),
    ]);
    assert!(
        v.len() == 2 && v[0].starts_with("2: ") && v[1].starts_with("4: "),
        "{v:?}"
    );
    // 64 needles together
    let all = |n: usize| {
        let v: Vec<String> = (0..n).map(|i| format!("\"{i:05}\"")).collect();
        on(
            1,
            raw,
            &format!(
                r#"{}, {{"op": "pm_all", "v": [{}]}}"#,
                pm("marker"),
                v.join(",")
            ),
        )
    };
    assert_eq!(not_loaded(&[all(63)]), [""; 0]);
    assert!(not_loaded(&[all(64)])[0].contains("at most 64 needles together"));
    let set = load(100, &[&all(63)]);
    let body: Vec<u8> = (0..63)
        .map(|i| format!("{i:05}"))
        .collect::<String>()
        .into_bytes();
    assert_eq!(tokens(&set, b"a/b", &body), "");
    assert_eq!(
        tokens(&set, b"a/b", &[&body[..], b"MARKER"].concat()),
        "1:T1;t=raw;o=321;past=1"
    );
}

#[test]
fn split_at_every_byte_and_at_the_window() {
    let set = load(64, &[&on(1, r#"{"t": "raw"}"#, &pm("base64_decode"))]);
    for at in 0..90usize {
        let b = [&vec![b'x'; at][..], b"Base64_DECODE", &b"yy"[..at % 3]].concat();
        let end = at + 13;
        let want = format!("1:T1;t=raw;o={end};past={}", u8::from(end > 64));
        assert_eq!(tokens(&set, b"a/b", &b), want);
        // every way to cut it in two, the body's last byte included
        for c in 0..=b.len() {
            let headers: &[(&[u8], &[u8])] = &[];
            let mut w = Whole::new(&set, b"POST", headers).unwrap();
            w.raw(&b[..c]);
            w.raw(&b[c..]);
            let req = Request {
                method: b"POST",
                headers,
                raw: b"",
                body_len: b.len() as u64,
                body: Body::Unread,
                body_status: BodyStatus::Ok,
                whole: Some(&w),
            };
            assert!(set.line(&req).ends_with(&want));
        }
    }
}

#[test]
fn a_match_in_the_window_and_one_past_it() {
    let set = load(100, &[&on(1, r#"{"t": "raw"}"#, &pm("needle"))]);
    let b = [&[b'.'; 40][..], b"needle", &[b'.'; 80], b"needle....needle"].concat();
    assert_eq!(
        tokens(&set, b"a/b", &b),
        "1:T1;t=raw;o=46;past=0 1:T1;t=raw;o=132;past=1"
    );
    // each side names its own first leg
    let leg = |t: &str, n: &str| {
        format!(
            r#"{{"tag": "{t}", "scope": "whole", "where": [{{"t": "raw"}}], "tf": ["lowercase"], "match": [{}]}}"#,
            pm(n)
        )
    };
    let head = r#"{"tag": "HEAD", "where": [{"t": "raw"}], "head": 50, "match": [{"op": "pm", "v": ["xy"]}]}"#;
    let rule = format!(
        r#"{{"id": 7, "legs": [{}, {head}, {}]}}"#,
        leg("ONE", "first"),
        leg("TWO", "second")
    );
    let set = load(100, &[&rule]);
    let far = [&[b'.'; 120][..], b"first"].concat();
    assert_eq!(tokens(&set, b"a/b", &far), "7:ONE;t=raw;o=125;past=1");
    let b = [&b"second"[..], &far].concat();
    assert_eq!(
        tokens(&set, b"a/b", &b),
        "7:TWO;t=raw;o=6;past=0 7:ONE;t=raw;o=131;past=1"
    );
    let b = [&b"xysecond"[..], &[b'.'; 120], b"second"].concat();
    assert_eq!(
        tokens(&set, b"a/b", &b),
        "7:HEAD;t=raw;o=0;past=0 7:TWO;t=raw;o=134;past=1"
    );
}

#[test]
fn parts_and_fields() {
    let all = r#"{"op": "pm_all", "v": ["$_get", "eval("]}"#;
    let set = load(
        512,
        &[
            &on(1, r#"{"t": "file"}"#, all),
            &on(2, r#"{"t": "field"}"#, all),
            &on(
                3,
                r#"{"t": "file", "class": ["png"]}, {"t": "file", "class_not": ["png", "text"]}"#,
                all,
            ),
        ],
    );
    let png = b"\x89PNG\r\n\x1a\n";
    // two needles in two parts are not one part's
    let apart = [
        part("name=a; filename=a.txt", b"eval("),
        part("name=b; filename=b.txt", b"$_GET"),
        part("name=c", b"eval($_GE"),
        part("name=d", b"T"),
        b"--b--\r\n".to_vec(),
    ]
    .concat();
    assert_eq!(tokens(&set, MP, &apart), "");
    let b = [
        part(
            "name=\"up load[]\"; filename=a.png",
            &[png, &b"eval($_GET"[..]].concat(),
        ),
        part("name=q", b"$_get eval("),
        b"--b--\r\n".to_vec(),
    ]
    .concat();
    assert_eq!(
        tokens(&set, MP, &b),
        format!(
            "1:T1;t=file;k=up%20load%5B%5D;o={0};past=0 2:T2;t=field;k=q;o={1};past=0 3:T3;t=file;k=up%20load%5B%5D;o={0};past=0",
            end_of(&b, b"eval($_GET"),
            end_of(&b, b"$_get eval(")
        )
    );
    // urlencoded: decoded, and where the last byte of an escape stands; what PHP
    // registers under no name is no field
    assert_eq!(
        tokens(&set, UE, b"a=%65val%28&[b=eval($_get&=eval($_get"),
        ""
    );
    assert_eq!(
        tokens(&set, UE, b"a+b=%24_G%45T+%65val%28x&c=1"),
        "2:T2;t=field;k=a%20b;o=23;past=0"
    );
    // what is behind a thousand decoys, each with every needle but one
    let mut b = Vec::new();
    for i in 0..1000 {
        b.extend(part(
            &format!("name=n{i}; filename=n{i}.txt"),
            b"eval( eval( eval(",
        ));
    }
    b.extend(part(
        "name=last; filename=l.txt",
        &[&[b' '; 5000][..], b"$_POST $_GET eval("].concat(),
    ));
    b.extend(b"--b--\r\n");
    let s = run(&set, MP, &b, 4096);
    assert!(
        s.line
            .ends_with(&format!("1:T1;t=file;k=last;o={};past=1", b.len() - 9)),
        "{}",
        s.line
    );
    // urlencoded pairs past the ones the facts keep, with nothing they look for
    let plain = load(512, &[&on(1, r#"{"t": "field"}"#, &pm("plain"))]);
    let b = [&b"a=b&".repeat(1000)[..], b"l%41st=x+pl%61in&a=b"].concat();
    assert_eq!(tokens(&plain, UE, &b), "1:T1;t=field;k=lAst;o=4016;past=1");
    // urlencoded pairs past the ones the facts keep
    let mut b = b"a=<?=&b=eval(&".repeat(1000);
    b.extend(b"last=$_get eval(");
    let want = format!(";k=last;o={};past=1", b.len());
    assert!(run(&set, UE, &b, 4096).line.ends_with(&want));
}

#[test]
fn archives_are_skipped_but_under_a_scripts_name() {
    let set = load(
        4096,
        &[
            &on(1, r#"{"t": "file"}"#, &pm("needle")),
            &on(2, r#"{"t": "raw"}"#, &pm("needle")),
        ],
    );
    let zip = [&b"PK\x03\x04"[..], &[b'.'; 600], b"needle"].concat();
    let body = |name: &str| {
        [
            part(&format!("name=f; filename={name}"), &zip),
            b"--b--\r\n".to_vec(),
        ]
        .concat()
    };
    let b = body("a.zip");
    let at = end_of(&b, b"needle");
    assert_eq!(tokens(&set, MP, &b), format!("2:T2;t=raw;o={at};past=0"));
    let b = body("a.php");
    assert_eq!(
        tokens(&set, MP, &b),
        format!("1:T1;t=file;k=f;o={at};past=0 2:T2;t=raw;o={at};past=0")
    );
}

#[test]
fn what_was_not_read_is_not_reported() {
    let when = |id: u32, t: &str, ct: &str| {
        on(id, t, &pm("needle")).replacen('{', &format!(r#"{{"when": {{"ct": ["{ct}"]}},"#), 1)
    };
    let set = load(
        64,
        &[
            &on(1, r#"{"t": "raw"}"#, &pm("needle")),
            &on(2, r#"{"t": "file"}"#, &pm("needle")),
            &when(3, r#"{"t": "raw"}"#, "other/"),
        ],
    );
    let b = [part("name=f; filename=x", b"needle"), b"--b--\r\n".to_vec()].concat();
    // cfm_body off: the raw bytes are still searched
    let s = run_as(&set, MP, &b, 9, cfm_waf::BUDGET, true);
    assert_eq!((s.hits.len(), s.nr), (1, vec![2]));
    // the search was made for one Content-Type, and the rules run for another
    let was: &[(&[u8], &[u8])] = &[(b"content-type", b"a/b")];
    let is: &[(&[u8], &[u8])] = &[(b"content-type", b"other/b")];
    let mut w = Whole::new(&set, b"POST", was).unwrap();
    w.raw(b"needle");
    let mut req = Request {
        method: b"POST",
        headers: is,
        raw: b"",
        body_len: 6,
        body: Body::Other,
        body_status: BodyStatus::Ok,
        whole: Some(&w),
    };
    let ids = |r: &Request| {
        let (h, nr) = set.eval(r);
        (h.iter().map(|h| h.id).collect::<Vec<_>>(), nr)
    };
    assert_eq!(ids(&req), (vec![1], vec![3]));
    // not all of the body went by, or nobody searched it
    req.body_len = 7;
    assert_eq!(ids(&req), (vec![], vec![1, 2, 3]));
    req.whole = None;
    assert_eq!(ids(&req), (vec![], vec![1, 2, 3]));
    // nothing for this request: no search at all
    let set = load(64, &[&when(3, r#"{"t": "raw"}"#, "other/")]);
    assert!(Whole::new(&set, b"POST", was).is_none());
    assert!(!Whole::new(&set, b"POST", is).unwrap().parts());
}

#[test]
fn parts_php_may_read_otherwise() {
    let set = load(200, &[&on(1, r#"{"t": "file"}"#, &pm("needle"))]);
    let glued = |inner: &[u8], tail: &[u8]| {
        [
            part("name=f; filename=x", &[b"text --b\r\n", inner].concat()),
            part("name=g; filename=y", tail),
            b"--b--\r\n".to_vec(),
        ]
        .concat()
    };
    let b = glued(b"nothing", b"nothing");
    assert!(run(&set, MP, &b, 9).facts.glued);
    assert_eq!(tokens(&set, MP, &b), "nr=1");
    let b = glued(b"needle", b"");
    assert_eq!(
        tokens(&set, MP, &b),
        format!("1:T1;t=file;k=f;o={};past=0", end_of(&b, b"needle"))
    );
    // the window's part is not known, a match past it is
    let b = glued(b"", &[&[b'.'; 200][..], b"needle"].concat());
    assert_eq!(
        tokens(&set, MP, &b),
        format!("nr=1 1:T1;t=file;k=g;o={};past=1", end_of(&b, b"needle"))
    );
}

/// What PHP finds behind a file it cancels is read twice: as the file's, and as
/// what it is. One needle is one match, the first reading's, however the body is
/// cut; the other reading's own is its own.
#[test]
fn behind_a_file_php_cancels() {
    let set = load(
        99,
        &[
            &on(1, r#"{"t": "file"}"#, &pm("needle")),
            &on(2, r#"{"t": "field"}"#, &pm("needle")),
            &on(
                3,
                r#"{"t": "file"}"#,
                r#"{"op": "pm_all", "v": ["first", "needle"]}"#,
            ),
        ],
    );
    let inner = |head: &str| {
        let hidden = part(head, b"xx needle");
        [
            part("name=MAX_FILE_SIZE", b"3"),
            part(
                "name=f; filename=x",
                &[b"first", &[b'.'; 10_233][..], &hidden].concat(),
            ),
            b"--b--\r\n".to_vec(),
        ]
        .concat()
    };
    let b = inner("name=h; filename=y");
    let o = end_of(&b, b"needle");
    let s = run(&set, MP, &b, 9);
    assert!(s.facts.cancelled == 1 && s.facts.glued);
    assert_eq!(
        tokens(&set, MP, &b),
        format!("nr=1,2,3 1:T1;t=file;k=f;o={o};past=1 3:T3;t=file;k=f;o={o};past=1")
    );
    let b = inner("name=h");
    assert_eq!(
        tokens(&set, MP, &b),
        format!(
            "nr=1,2,3 1:T1;t=file;k=f;o={0};past=1 2:T2;t=field;k=h;o={0};past=1 3:T3;t=file;k=f;o={0};past=1",
            end_of(&b, b"needle")
        )
    );
    // and a field after the file, which both have: the first in the body is named
    let mut b = inner("name=h");
    b.truncate(b.len() - 7);
    b.extend(part("name=after", b"needle"));
    b.extend(b"--b--\r\n");
    let o = end_of(&b, b"needle");
    assert!(tokens(&set, MP, &b).contains(&format!("2:T2;t=field;k=h;o={o};past=1")));
}

#[test]
fn all_of_and_the_budget() {
    let rule = |c: &str| {
        on(1, r#"{"t": "raw"}"#, &pm("needle")).replacen(
            '{',
            &format!(r#"{{"all_of": [{{"where": [{c}], "match": [{{"op": "pm", "v": ["a"]}}]}}],"#),
            1,
        )
    };
    let far = [&b"needle"[..], &[b'.'; 50], b"needle"].concat();
    let set = load(20, &[&rule(r#"{"t": "header", "key": "content-type"}"#)]);
    assert_eq!(tokens(&set, b"b/c", &far), "");
    assert_eq!(
        tokens(&set, b"a/b", &far),
        "1:T1;t=raw;o=6;past=0 1:T1;t=raw;o=62;past=1"
    );
    // what it asks beside it was not read: neither match is one
    let set = load(20, &[&rule(r#"{"t": "field"}"#)]);
    let s = run_as(&set, MP, &far, 9, cfm_waf::BUDGET, true);
    assert_eq!((s.hits.len(), s.nr), (0, vec![1]));
    // nor is one that stands past the window alone
    let s = run_as(&set, MP, &far[6..], 9, cfm_waf::BUDGET, true);
    assert_eq!((s.hits.len(), s.nr), (0, vec![1]));
    // a spent budget takes nothing from a search that is done
    let spend = r#"{"id": 9, "tag": "S", "where": [{"t": "raw"}], "head": 20, "match": [{"op": "pm", "v": ["zz"]}]}"#;
    let set = load(20, &[spend, &on(1, r#"{"t": "raw"}"#, &pm("needle"))]);
    let s = run_as(&set, b"a/b", &far, 9, 10, false);
    assert_eq!(
        (s.hits.iter().map(|h| h.past).collect::<Vec<_>>(), s.nr),
        (vec![false, true], vec![9])
    );
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 33) as usize % n
    }
}

/// One value, with where each of its bytes ends in the body.
struct Val {
    file: bool,
    class: &'static str,
    key: Vec<u8>,
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

/// The values of a body, from what else reads them: the scanner's ranges, the
/// engine's pairs.
fn values(ct: &[u8], body: &[u8]) -> Vec<Val> {
    if ct == UE {
        return form::pairs(body)
            .filter_map(|p| {
                let name = form::decode(p.name).into_owned();
                let bytes = form::decode(p.value).into_owned();
                let ends = (1..=bytes.len())
                    .map(|k| p.value_at + form::encoded_at(p.value, k))
                    .collect();
                form::registers(&name).then_some(Val {
                    file: false,
                    class: "",
                    key: name,
                    bytes,
                    ends,
                })
            })
            .collect();
    }
    let mut s = Scanner::new(needles(), ct, limits(), Policy::default()).with_ranges(u64::MAX);
    s.feed(body);
    let f = s.finish();
    f.ranges
        .iter()
        .filter(|r| !(r.file && r.class.name() == "gzip"))
        .map(|r| Val {
            file: r.file,
            class: r.class.name(),
            key: r.name.clone(),
            bytes: body[r.start as usize..r.end as usize].to_vec(),
            ends: (r.start as usize + 1..=r.end as usize).collect(),
        })
        .collect()
}

/// Where a condition holds in a value: the ends of the matches that find the
/// last thing it needs, or any after that.
fn ends(v: &Val, groups: &[&[&[u8]]]) -> Vec<usize> {
    let low = v.bytes.to_ascii_lowercase();
    let mut has = vec![false; groups.len()];
    let mut out = Vec::new();
    for e in 1..=low.len() {
        let mut any = false;
        for (g, h) in groups.iter().zip(&mut has) {
            let hit = g.iter().any(|n| low[..e].ends_with(n));
            any |= hit;
            *h |= hit;
        }
        if any && has.iter().all(|&h| h) {
            out.push(v.ends[e - 1]);
        }
    }
    out
}

/// Against a search that keeps everything and is not clever: random bodies of
/// needles, pieces of them and what tells parts apart.
#[test]
fn as_a_plain_search_finds_it() {
    const W: usize = 150;
    type Want = (u32, &'static [&'static [&'static [u8]]], fn(&Val) -> bool);
    let rules = [
        on(
            1,
            r#"{"t": "file"}"#,
            r#"{"op": "pm", "v": ["abcab", "bcabc"]}"#,
        ),
        on(
            2,
            r#"{"t": "field"}"#,
            r#"{"op": "pm_all", "v": ["abcab", "cabca"]}"#,
        ),
        on(
            3,
            r#"{"t": "file", "class": ["php", "gif"]}"#,
            r#"{"op": "pm", "v": ["abcab", "<?php"]}"#,
        ),
        on(
            4,
            r#"{"t": "field"}"#,
            r#"{"op": "pm", "v": ["a b&c", "abcab"]}, {"op": "pm", "v": ["ababab", "xabcab"]}"#,
        ),
        on(
            5,
            r#"{"t": "raw"}"#,
            r#"{"op": "pm_all", "v": ["abcab", "y=abc", "ababa"]}"#,
        ),
    ];
    let set = load(W, &rules.iter().map(String::as_str).collect::<Vec<_>>());
    let want: &[Want] = &[
        (1, &[&[b"abcab", b"bcabc"]], |v| v.file),
        (2, &[&[b"abcab"], &[b"cabca"]], |v| {
            !v.file && v.class != "raw"
        }),
        (3, &[&[b"abcab", b"<?php"]], |v| {
            v.file && ["php", "gif"].contains(&v.class)
        }),
        (4, &[&[b"a b&c", b"abcab"], &[b"ababab", b"xabcab"]], |v| {
            !v.file && v.class != "raw"
        }),
        (5, &[&[b"abcab"], &[b"y=abc"], &[b"ababa"]], |v| {
            v.class == "raw"
        }),
    ];
    let mp: &[&[u8]] = &[
        b"\r\n--b\r\nContent-Disposition: form-data; name=x\r\n\r\n",
        b"\r\n--b\r\nContent-Disposition: form-data; name=y; filename=z\r\n\r\n",
        b"\r\n--b\r\nContent-Disposition: form-data; name=y; filename=z\r\n\r\n",
        b"\r\n--b\r\nContent-Disposition: form-data; name=\"[\"; filename=z\r\n\r\n",
        b"\r\n--b\r\nContent-Disposition: form-data; name=MAX_FILE_SIZE\r\n\r\n3",
        b"\r\n--b\r\nContent-Type: x\r\n\r\n",
        b"\r\n--b",
        b"\r\n-",
        b"\r",
        b"\n",
        b"\x1f\x8b\x08",
        b"GIF89a",
        b"<?php ",
    ];
    let ue: &[&[u8]] = &[
        b"&x=", b"&y=", b"&=", b"&", b"%", b"%6", b"%61", b"%42", b"a+b%26c", b"[=", b"+",
    ];
    let any: &[&[u8]] = &[
        b"abcab", b"abc", b"ABCABC", b"ab", b"a", b"b", b"c", b"xabcab", b"ababab", b".",
    ];
    let mut r = Rng(0xA0761D6478BD642F);
    let (mut near, mut far, mut some) = (0, 0, 0);
    for n in 0..30_000 {
        let ct = if n % 3 == 0 { UE } else { MP };
        let bits = if n % 3 == 0 { ue } else { mp };
        let mut b = if ct == MP {
            b"--b\r\nContent-Disposition: form-data; name=first\r\n\r\n".to_vec()
        } else {
            b"n=".to_vec()
        };
        if ct == MP && n % 8 == 1 {
            // a file PHP cancels, and reads on inside of
            b = part("name=MAX_FILE_SIZE", b"3");
            b.extend_from_slice(
                b"--b\r\nContent-Disposition: form-data; name=big; filename=z\r\n\r\n",
            );
            // where PHP reads on from
            b.extend(vec![b'.'; 10_238]);
            if r.below(4) > 0 {
                b.extend_from_slice(&mp[r.below(4)][2..]);
            }
        }
        for _ in 0..r.below(24) {
            match r.below(12) {
                0..=2 => b.extend_from_slice(bits[r.below(bits.len())]),
                3 if ct == MP && r.below(8) == 0 => b.extend([b'.'; 5130]),
                _ => b.extend_from_slice(any[r.below(any.len())]),
            }
        }
        let got = run(&set, ct, &b, usize::MAX);
        let cut = run(&set, ct, &b, 1 + r.below(9));
        assert_eq!(got.line, cut.line, "{n}: {:?}", String::from_utf8_lossy(&b));
        let mut vals = values(ct, &b);
        vals.push(Val {
            file: false,
            class: "raw",
            key: Vec::new(),
            bytes: b.clone(),
            ends: (1..=b.len()).collect(),
        });
        for (id, groups, of) in want {
            for past in [false, true] {
                let first = vals
                    .iter()
                    .filter(|v| of(v))
                    .flat_map(|v| ends(v, groups).into_iter().map(|e| (e, v.key.clone())))
                    .filter(|(e, _)| (*e > W) == past)
                    .min_by_key(|(e, _)| *e);
                let hit = got.hits.iter().find(|h| h.id == *id && h.past == past);
                let hit = hit.map(|h| (h.offset, h.key.clone().unwrap_or_default()));
                assert_eq!(
                    hit,
                    first,
                    "{n}: rule {id} past {past} {}",
                    String::from_utf8_lossy(&b)
                );
                let nr =
                    got.facts.glued && *id != 5 && !got.hits.iter().any(|h| h.id == *id && !h.past);
                assert_eq!(got.nr.contains(id), nr, "{n}: rule {id}");
                *(if past { &mut far } else { &mut near }) += u32::from(first.is_some());
            }
        }
        some += u32::from(got.facts.cancelled > 0);
    }
    // it tested something
    assert!(
        near > 10_000 && far > 3_000 && some > 100,
        "{near} {far} {some}"
    );
}

// `base64` before `lowercase` (engine 17)

fn b64(s: &[u8]) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for c in s.chunks(3) {
        let n = c.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] } else { b'=' });
        }
    }
    out
}

/// A rule on what `t` holds in base64, `layers` times over.
fn deep(id: u32, t: &str, layers: usize, ops: &str) -> String {
    on(id, t, ops).replace(r#"["lowercase"]"#, &format!("[{}\"lowercase\"]", "\"base64\", ".repeat(layers)))
}

const JSON: &[u8] = b"application/json";
const NEEDLE: &[u8] = b"<?php system(1);";

fn hits(set: &RuleSet, ct: &[u8], body: &[u8]) -> Vec<(u32, bool, usize)> {
    tokens(set, ct, body);
    run(set, ct, body, 1 << 20).hits.iter().map(|h| (h.id, h.past, h.offset)).collect()
}

#[test]
fn base64_in_a_value() {
    let set = load(
        99,
        &[
            &deep(1, r#"{"t": "field"}"#, 1, &pm("<?php")),
            &deep(2, r#"{"t": "field"}"#, 2, &pm("<?php")),
            &deep(3, r#"{"t": "file"}"#, 1, &pm("<?php")),
            &deep(4, r#"{"t": "raw"}"#, 1, &pm("<?php")),
            &deep(5, r#"{"t": "raw"}"#, 2, &pm("<?php")),
            &on(6, r#"{"t": "field"}"#, &pm("<?php")),
        ],
    );
    let ids = |ct: &[u8], b: &[u8]| {
        let mut v: Vec<u32> = hits(&set, ct, b).iter().map(|h| h.0).collect();
        v.dedup();
        v
    };
    let (once, twice) = (b64(NEEDLE), b64(&b64(NEEDLE)));
    let form = |v: &[u8]| {
        let mut b = b"n=x&a=".to_vec();
        for &c in v {
            b.extend(format!("%{c:02x}").bytes());
        }
        b
    };
    assert_eq!(ids(UE, &form(NEEDLE)), [6]);
    assert_eq!(ids(UE, &form(&once)), [1, 4][..1]);
    assert_eq!(ids(UE, &form(&twice)), [2]);
    // three times is not looked into
    assert_eq!(ids(UE, &form(&b64(&twice))), Vec::<u32>::new());
    // in code, in a data: URI, in what another layer holds
    let code = [b"eval(base64_decode('", &once[..], b"'));"].concat();
    assert_eq!(ids(UE, &form(&code)), [1]);
    assert_eq!(ids(UE, &form(&b64(&code))), [2]);
    let inner = [br#"{"cmd":"echo "#, &once[..], br#" | base64 -d > a.php"}"#].concat();
    assert_eq!(ids(UE, &form(&b64(&inner))), [2]);
    // what PHP skips
    let mut junk = once.clone();
    junk.insert(2, b'!');
    junk.insert(7, b' ');
    assert_eq!(ids(UE, &form(&junk)), [1]);
    assert_eq!(ids(UE, &form(&b64(&junk))), [2]);
    // a file and a field of a multipart body: the raw bytes hold it as well
    let mp = |head, v: &[u8]| [part(head, v), b"--b--\r\n".to_vec()].concat();
    assert_eq!(ids(MP, &mp("name=a", &once)), [1, 4]);
    assert_eq!(ids(MP, &mp("name=a; filename=b", &once)), [3, 4]);
    assert_eq!(ids(MP, &mp("name=a", &twice)), [2, 5]);
    // JSON as PHP writes it, and its other spellings
    let json = |v: &[u8]| [br#"{"q\"x":1,"a":""#, v, br#""}"#].concat();
    let esc = |v: &[u8], from: &str, to: &str| String::from_utf8_lossy(v).replace(from, to).into_bytes();
    let slashed = b64(b"\xff\xff\xff???<?php system(1);");
    assert!(slashed.contains(&b'/'));
    assert_eq!(ids(JSON, &json(&once)), [4]);
    assert_eq!(ids(JSON, &json(&esc(&slashed, "/", "\\/"))), [4]);
    assert_eq!(ids(JSON, &json(&esc(&slashed, "/", "\\u002f"))), [4]);
    assert_eq!(ids(JSON, &json(&esc(&once, "w", "\\u0077"))), [4]);
    assert_eq!(ids(JSON, &json(&junk)), [4]);
    assert_eq!(ids(JSON, &json(&twice)), [5]);
    // much of it in front, and in the layer below
    let junk = [&[b' '; 64][..], &junk, b"!!"].concat();
    assert_eq!(ids(UE, &form(&junk)), [1]);
    assert_eq!(ids(UE, &form(&b64(&junk))), [2]);
    assert_eq!(ids(JSON, &json(&junk)), [4]);
    // a file that is text, and one that is not
    let file = |v: &[u8]| mp("name=a; filename=b.txt", v);
    let mut spaced = once.clone();
    spaced.insert(9, b'!');
    assert!(ids(MP, &file(&spaced)).contains(&3));
    // a text that is no JSON has no strings and no escapes, one that opens as JSON has
    let quote = [&once[..5], b"\"", &once[5..9], b"\\n", &once[10..]].concat();
    assert_eq!(ids(b"text/plain", &[&once[..5], b"\"", &once[5..]].concat()), [4]);
    assert_eq!(ids(b"text/plain", &json(&esc(&once, "w", "\\u0077"))), [4]);
    // PHP skips the `\\` and reads the `n`
    assert_eq!(ids(b"text/plain", &quote), [4]);
    let folded = [&once[..8], b"\\r\\n", &once[8..]].concat();
    assert_eq!(ids(JSON, &json(&folded)), [4]);
}

#[test]
fn base64_past_the_window() {
    let set = load(200, &[&deep(1, r#"{"t": "field"}"#, 1, &pm("<?php")), &deep(2, r#"{"t": "field"}"#, 2, &pm("<?php"))]);
    // `<?php` is there with the seventh character
    let b = [b"a=".to_vec(), b64(NEEDLE), b"&b=".to_vec(), vec![b'.'; 300], b64(NEEDLE)].concat();
    let at = b.len() - b64(NEEDLE).len();
    assert_eq!(hits(&set, UE, &b), [(1, false, 9), (1, true, at + 7)]);
    // megabytes of it, and a chunk that is cut anywhere
    let b = [b"a=".to_vec(), b64(&vec![b'x'; 300_000]), b64(NEEDLE)].concat();
    assert_eq!(hits(&set, UE, &b), [(1, true, b.len() - b64(NEEDLE).len() + 7)]);
}

/// The field a match is in is named, though it is read on only when the next one begins.
#[test]
fn base64_names_its_field() {
    let set = load(99, &[&deep(1, r#"{"t": "field"}"#, 1, &pm("<?php"))]);
    let b = [b"a=1&hit=".to_vec(), b64(b"<?php"), b"&after=2".to_vec()].concat();
    assert_eq!(tokens(&set, UE, &b), "1:T1;t=field;k=hit;o=15;past=0");
    let b = [part("name=hit", &b64(b"<?php")), part("name=f; filename=x", b"2"), b"--b--\r\n".to_vec()].concat();
    assert_eq!(tokens(&set, MP, &b), format!("1:T1;t=field;k=hit;o={};past=0", end_of(&b, b"PD9waHA")));
}

/// JSON's strings, against decoding them plainly: each as PHP does, and the runs of the text.
#[test]
fn base64_in_json_as_plain_decoding_finds_it() {
    let any = r#"{"op": "pm", "v": ["abcab", "bcabc"]}"#;
    let set = load(120, &[&deep(1, r#"{"t": "raw"}"#, 1, any), &deep(2, r#"{"t": "raw"}"#, 2, any)]);
    let mut r = Rng(0x2545F4914F6CDD1D);
    let mut some = 0;
    for _ in 0..10_000 {
        // the text, and what each of its characters is where it ends
        let (mut b, mut plain) = (Vec::new(), Text::new());
        let put = |b: &mut Vec<u8>, plain: &mut Text, s: &[u8], c: u8| {
            b.extend_from_slice(s);
            plain.push((c, b.len()));
        };
        put(&mut b, &mut plain, b"[", b'[');
        for _ in 0..1 + r.below(4) {
            put(&mut b, &mut plain, b"\"", b'"');
            for _ in 0..r.below(4) {
                let words = [&b"abcab"[..], b"bcabc", b"?>?>?>", b"....abababcabca"];
                let mut v = b64(&[words[r.below(4)], words[r.below(4)]].concat());
                if r.below(3) == 0 {
                    v = b64(&v);
                }
                if r.below(3) == 0 {
                    v.insert(r.below(v.len()), b"!\n=/ "[r.below(5)]);
                }
                for c in v {
                    match (c, r.below(4)) {
                        (b'/', 0) => put(&mut b, &mut plain, b"\\/", c),
                        (b'\n', _) => put(&mut b, &mut plain, b"\\n", c),
                        (_, 0) if r.below(9) == 0 => put(&mut b, &mut plain, format!("\\u{c:04x}").as_bytes(), c),
                        _ => put(&mut b, &mut plain, &[c], c),
                    }
                }
            }
            put(&mut b, &mut plain, b"\"", b'"');
            put(&mut b, &mut plain, b",", b',');
        }
        let strings: Vec<Text> = plain.split(|c| c.0 == b'"').map(<[_]>::to_vec).collect();
        let mut want: Vec<(u32, bool, usize)> = Vec::new();
        let mut take = |id: u32, t: &Text| {
            let v = Val { file: false, class: "", key: vec![], bytes: t.iter().map(|x| x.0).collect(), ends: t.iter().map(|x| x.1).collect() };
            want.extend(ends(&v, &[&[b"abcab", b"bcabc"]]).into_iter().map(|e| (id, e > 120, e)));
        };
        for s in &strings {
            let (runs, all) = opened(s, true);
            let all = all.unwrap();
            runs.iter().chain([&all]).for_each(|t| take(1, t));
            runs.iter().for_each(|t| opened(t, false).0.iter().for_each(|t| take(2, t)));
            let (runs, all) = opened(&all, true);
            runs.iter().chain(&all).for_each(|t| take(2, t));
        }
        want.sort_unstable();
        want.dedup_by_key(|w| (w.0, w.1));
        let mut got = hits(&set, JSON, &b);
        got.sort_unstable();
        assert_eq!(got, want, "{}", String::from_utf8_lossy(&b));
        some += usize::from(!want.is_empty());
    }
    assert!(some > 3000, "{some}");
}

#[test]
fn base64_and_what_a_file_may_say() {
    for (rule, why) in [
        (deep(1, r#"{"t": "raw"}"#, 3, &pm("<?php")), "at most 2 times"),
        (on(1, r#"{"t": "raw"}"#, &pm("<?php")).replace(r#"["lowercase"]"#, r#"["lowercase", "base64"]"#), "no other transform but base64 before it"),
        (r#"{"id": 1, "tag": "X", "where": [{"t": "raw"}], "head": 9, "tf": ["base64"], "match": [{"op": "pm", "v": "abc"}]}"#.into(), "only with scope whole"),
    ] {
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{rule}]}}"#).as_bytes());
        assert!(s.not_loaded.len() == 1 && s.not_loaded[0].1.contains(why), "{:?}", s.not_loaded);
    }
}

type Text = Vec<(u8, usize)>;

/// What `v` holds in base64: its runs, and all of it as PHP takes it.
fn opened(v: &Text, whole: bool) -> (Vec<Text>, Option<Text>) {
    let digit = |c: u8, url: bool| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'-' if url => Some(62),
        b'_' if url => Some(63),
        _ => None,
    };
    let decode = |d: &[(u8, usize)]| -> Text {
        d.chunks(4)
            .flat_map(|q| {
                let n = q.iter().fold(0u32, |n, &(v, _)| n << 6 | u32::from(v)) << (6 * (4 - q.len()));
                (1..q.len()).map(move |i| ((n >> (24 - 8 * i)) as u8, q[i].1)).collect::<Vec<_>>()
            })
            .collect()
    };
    let (mut runs, mut run) = (Vec::new(), Vec::new());
    for &(c, e) in v {
        match digit(c, true) {
            Some(d) => run.push((d, e)),
            None if b"\r\n\t".contains(&c) && run.len() % 4 == 0 => {}
            None => runs.push(std::mem::take(&mut run)),
        }
    }
    runs.push(run);
    let runs = runs.iter().filter(|r| r.len() >= 16).map(|r| decode(r)).collect();
    let mut all: Text = Vec::new();
    for &(c, e) in v {
        all.extend(digit(c, false).map(|d| (d, e)));
    }
    (runs, whole.then(|| decode(&all)))
}

/// Against decoding it all, plainly: random values of base64, of base64 of it, cut and
/// mixed with what ends a run, what PHP skips and words.
#[test]
fn base64_as_plain_decoding_finds_it() {
    let rules = [
        deep(1, r#"{"t": "field"}"#, 1, r#"{"op": "pm", "v": ["abcab", "bcabc"]}"#),
        deep(2, r#"{"t": "field"}"#, 2, r#"{"op": "pm", "v": ["abcab", "bcabc"]}"#),
        deep(3, r#"{"t": "field"}"#, 1, r#"{"op": "pm_all", "v": ["ababa", "cabca"]}"#),
    ];
    let set = load(120, &rules.iter().map(String::as_str).collect::<Vec<_>>());
    let mut r = Rng(0x9E3779B97F4A7C15);
    let (mut one, mut two) = (0, 0);
    for _ in 0..20_000 {
        let mut b = Vec::new();
        for f in 0..1 + r.below(3) {
            b.extend_from_slice(if f == 0 { b"n=" } else { b"&m=" });
            for _ in 0..r.below(8) {
                let some = |r: &mut Rng| (0..r.below(30)).map(|_| b"abcABC."[r.below(7)]).collect::<Vec<u8>>();
                let words = [&b"abcab"[..], b"bcabc", b"xx", b"abababcabca"];
                let mut v = match r.below(6) {
                    0 => b64(&some(&mut r)),
                    1 | 2 => b64(&[&some(&mut r)[..], words[r.below(4)], &some(&mut r)].concat()),
                    3 => {
                        let inner = b64(&[&some(&mut r)[..], words[r.below(4)], b"...."].concat());
                        b64(&[&some(&mut r)[..], &b" ;'!\n"[r.below(5)..][..1], &inner, b"' "].concat())
                    }
                    4 => some(&mut r),
                    _ => (0..r.below(4)).map(|_| b" .!\n\r=-_"[r.below(8)]).collect(),
                };
                if r.below(3) == 0 && !v.is_empty() {
                    v.insert(r.below(v.len()), b"!\n=-/ "[r.below(6)]);
                }
                for c in v {
                    if c.is_ascii_alphanumeric() {
                        b.push(c)
                    } else {
                        b.extend(format!("%{c:02x}").bytes())
                    }
                }
            }
        }
        let mut want: Vec<(u32, bool, usize)> = Vec::new();
        let mut take = |id: u32, t: &Text, groups: &[&[&[u8]]]| {
            let v = Val { file: false, class: "", key: vec![], bytes: t.iter().map(|x| x.0).collect(), ends: t.iter().map(|x| x.1).collect() };
            want.extend(ends(&v, groups).into_iter().map(|e| (id, e > 120, e)));
        };
        const ANY: &[&[&[u8]]] = &[&[b"abcab", b"bcabc"]];
        for v in values(UE, &b) {
            let v: Text = v.bytes.iter().copied().zip(v.ends.iter().copied()).collect();
            let (runs, all) = opened(&v, true);
            let all = all.unwrap();
            for t in runs.iter().chain([&all]) {
                take(1, t, ANY);
            }
            // all the runs of a value are one text to a condition that needs two things
            let runs_of: Text = runs.iter().flat_map(|r| r.iter().copied().chain([(0, 0)])).collect();
            for t in [&runs_of, &all] {
                take(3, t, &[&[b"ababa"], &[b"cabca"]]);
            }
            for t in &runs {
                opened(t, false).0.iter().for_each(|t| take(2, t, ANY));
            }
            let (runs, all) = opened(&all, true);
            runs.iter().chain(&all).for_each(|t| take(2, t, ANY));
        }
        want.sort_unstable();
        want.dedup_by_key(|w| (w.0, w.1));
        let mut got = hits(&set, UE, &b);
        got.sort_unstable();
        assert_eq!(got, want, "{}", String::from_utf8_lossy(&b));
        one += usize::from(want.iter().any(|w| w.0 == 1));
        two += usize::from(want.iter().any(|w| w.0 == 2));
    }
    assert!(one > 3000 && two > 1000, "{one} {two}");
}
