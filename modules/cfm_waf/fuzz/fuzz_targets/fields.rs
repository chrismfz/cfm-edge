#![no_main]
// The fields as PHP registers them (src/fields.rs). The input is
// `<Content-Type>\xff<query>\xff<body>`, `~` in front of the Content-Type the boundary `b`:
// - every field and part stands inside of what it was read from, and what is read of a
//   body is bounded, however its parts stand inside one another;
// - a body read once has the names and sizes `cfm_body`'s scanner, which follows the same
//   PHP over a stream, finds in it.
use cfm_body::{markers::Needles, Limits, Policy, Scanner};
use cfm_waf::fields::{php_name, From, Posted};
use cfm_waf::{form, Asked};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fuzz_target!(|data: &[u8]| {
    static NEEDLES: OnceLock<Needles> = OnceLock::new();
    let mut of = data.splitn(3, |&b| b == 0xff);
    let mut next = || of.next().unwrap_or(b"");
    let (ct, query, body) = (next(), next(), next());
    let ct = match ct {
        [b'~', rest @ ..] => [b"multipart/form-data; boundary=b", rest].concat(),
        ct => ct.to_vec(),
    };
    // a header holds neither
    if ct.contains(&0) || ct.contains(&b'\n') {
        return;
    }
    let q = Asked {
        method: b"POST",
        query: Some(query),
        body: Some(body),
        headers: &[(b"content-type", &ct)],
        ..Asked::default()
    };
    let posted = Posted::of(&q);
    let mut ours = Vec::new();
    for f in posted.each(&q) {
        let of = if f.from == From::Query { query } else { body };
        assert!(f.value().len() <= of[f.at.clone()].len());
        assert!(php_name(&f.name).len() <= f.name.len());
        if f.from == From::Body && form::registers(&f.name) {
            ours.push((f.name.to_vec(), f.value().len() as u64));
        }
    }
    let again = match &posted {
        Posted::Multipart(p) => {
            let fields = p.parts.iter().filter(|p| p.filename.is_none());
            let read: usize = fields.map(|p| body[p.at.clone()].len()).sum();
            assert!(read <= 5 * body.len() + 8192);
            assert!(!p.over || p.again);
            p.again
        }
        _ => false,
    };
    if again || body.is_empty() || matches!(posted, Posted::Nothing) {
        return;
    }
    let limits = Limits { max_parts: 1 << 20, max_name: 1 << 20, ..Limits::default() };
    // ngx_cfm gives it the header as Apache does: without the blanks around it
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let from = ct.iter().position(|c| !blank(c)).unwrap_or(ct.len());
    let to = ct.iter().rposition(|c| !blank(c)).map_or(from, |i| i + 1);
    let mut s = Scanner::new(NEEDLES.get_or_init(Needles::new), &ct[from..to], limits, Policy::default());
    s.feed(body);
    let of = s.finish().parts;
    let theirs: Vec<_> = of.into_iter().filter(|p| !p.file && p.php_key.is_some()).map(|p| (p.name, p.size)).collect();
    // a multipart body without a boundary is one part to the scanner, and nothing to PHP
    if !(ours.is_empty() && matches!(&posted, Posted::Multipart(p) if p.parts.is_empty())) {
        assert_eq!(ours, theirs);
    }
});
