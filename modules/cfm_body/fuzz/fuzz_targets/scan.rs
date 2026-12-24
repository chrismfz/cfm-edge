//! The scanner never panics, reads every byte, gives the same facts however the
//! body is cut into chunks, and writes a well-formed summary line, whole or
//! within a budget (summary_max). What it says of the values as it reads them
//! (with_tap) does not depend on the chunks either.
#![no_main]
use cfm_body::markers::Needles;
use cfm_body::{Facts, Limits, Policy, Scanner, Tap};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

#[path = "common.rs"]
mod common;

fn needles() -> &'static Needles {
    static N: OnceLock<Needles> = OnceLock::new();
    N.get_or_init(Needles::new)
}

fn run(ct: &[u8], chunks: &[&[u8]]) -> Facts {
    run_with(ct, chunks, Limits::default())
}

fn run_with(ct: &[u8], chunks: &[&[u8]], limits: Limits) -> Facts {
    // ranges: of the parts in the window, however the body is cut
    let upto = limits.window;
    let mut s = Scanner::new(needles(), ct, limits, Policy::default()).with_ranges(upto);
    for c in chunks {
        s.feed(c);
    }
    s.finish()
}

/// A value: file, name, class, and each byte with its offset.
type Value = (bool, Vec<u8>, &'static str, Vec<(u64, u8)>);

/// The values either reading was said to have, but for the empty ones.
fn tapped(ct: &[u8], chunks: &[&[u8]], limits: Limits) -> ([Vec<Value>; 2], Facts) {
    let mut out: [Vec<Value>; 2] = Default::default();
    let mut s = Scanner::new(needles(), ct, limits, Policy::default()).with_tap(|t| match t {
        Tap::Part { inside, file, name, class } => {
            let class = if file { class.name() } else { "" };
            out[usize::from(inside)].push((file, name[..name.len().min(64)].to_vec(), class, Vec::new()));
        }
        Tap::Bytes { inside, at, bytes } => {
            let v = &mut out[usize::from(inside)].last_mut().expect("bytes of no part").3;
            assert!(v.last().is_none_or(|l| l.0 < at), "a byte twice, or back");
            v.extend(bytes.iter().enumerate().map(|(k, &b)| (at + k as u64, b)));
        }
    });
    for c in chunks {
        s.feed(c);
    }
    let f = s.finish();
    for o in &mut out {
        o.retain(|v| !v.3.is_empty());
    }
    (out, f)
}

fn check_tap(ct: &[u8], body: &[u8], cuts: &[usize], whole: &Facts) {
    let (vals, f) = tapped(ct, &[body], Limits::default());
    // it only listens
    assert_eq!((f.bytes, f.n_parts, f.parts.len()), (whole.bytes, whole.n_parts, whole.parts.len()));
    let (cut, _) = tapped(ct, &common::chunks(body, cuts), Limits::default());
    assert_eq!(cut, vals, "tap, cuts {cuts:?}");
    // few parts kept: the pairs past them are told all the same
    let few = Limits { max_parts: 1, ..Limits::default() };
    if f.enc == cfm_body::Encoding::Urlencoded {
        assert_eq!(tapped(ct, &[body], few).0, vals, "tap, max_parts 1");
    }
    for (at, b) in vals.iter().flatten().flat_map(|v| &v.3) {
        let raw = body[*at as usize];
        assert!(raw == *b || f.enc == cfm_body::Encoding::Urlencoded, "byte {at}");
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((ct, body, cuts, _)) = common::split(data) else { return };
    let whole = run(&ct, &[body]);
    assert_eq!(whole.bytes, body.len() as u64);
    assert!(whole.n_parts >= whole.parts.len() as u64);
    check_bounds(&whole, &Limits::default());
    check_ranges(&whole, &Limits::default());
    let cut = run(&ct, &common::chunks(body, &cuts));
    assert_eq!(cut, whole, "cuts {cuts:?}");
    if body.len() <= 512 {
        let bytewise: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(run(&ct, &bytewise), whole, "byte by byte");
    }
    check_tap(&ct, body, &cuts, &whole);
    common::check_summary(&whole.summary(), whole.bytes);
    common::check_past(&whole);
    // a small window, so markers end past it in the fuzzer's short bodies:
    // which marker is past (`past_<marker>`) never depends on the chunking
    for w in [16u64, 200] {
        let l = Limits { window: w, ..Limits::default() };
        let f = run_with(&ct, &[body], l.clone());
        assert_eq!(run_with(&ct, &common::chunks(body, &cuts), l.clone()), f, "window {w}, cuts {cuts:?}");
        common::check_past(&f);
        common::check_summary(&f.summary(), f.bytes);
        common::check_summary_max(&f, 600);
    }
    for max in [0, 120, 600, 4096] {
        common::check_summary_max(&whole, max);
    }
    // a host whose PHP reads few or many files (cfm_body_max_uploads), and
    // every file read, as by default, with few places for those with evidence
    // (they count only past max_parts: few of those too, or no input gets there)
    for (n, places, parts) in [(2, 1000, 256), (64, 1000, 256), (Limits::ALL_FILES, 8, 256), (Limits::ALL_FILES, 2, 2)] {
        let l = Limits {
            php_max_file_uploads: n,
            max_evidence_files: places,
            max_parts: parts,
            ..Limits::default()
        };
        let f = run_with(&ct, &[body], l.clone());
        check_bounds(&f, &l);
        common::check_summary_max(&f, 4096);
    }
});

/// Every multipart part PHP registers that starts in the window, and no other.
fn check_ranges(f: &Facts, l: &Limits) {
    let listed: Vec<_> = f
        .parts
        .iter()
        .filter(|p| p.php_key.is_some() && !p.no_file && p.raw_start <= l.window)
        .map(|p| (p.raw_start, p.raw_start + p.size, p.file, p.class))
        .collect();
    let mut got: Vec<_> = f.ranges.iter().map(|r| (r.start, r.end, r.file, r.class)).collect();
    assert!(got.iter().all(|r| r.0 <= l.window && r.0 <= r.1 && r.1 <= f.bytes));
    if f.enc != cfm_body::Encoding::Multipart {
        assert!(got.is_empty());
    } else if f.n_parts == f.parts.len() as u64 {
        let mut listed = listed;
        listed.sort_by_key(|r| (r.0, r.1, r.2));
        got.sort_by_key(|r| (r.0, r.1, r.2));
        assert_eq!(got, listed);
    }
}

/// Past max_parts: the files PHP reads with evidence (ranks 0 and 1), at most
/// max_evidence_files in each of their places and one more that rule 418 blocks
/// on, and the rank-2 / rank-3 quotas.
fn check_bounds(f: &Facts, l: &Limits) {
    let php = l.php_max_file_uploads as usize;
    let most = l.max_evidence_files.min(php);
    // three places, and three for the parts PHP finds inside files cancelled at
    // MAX_FILE_SIZE; without those, PHP's own limit bounds them all
    let files = if f.cancelled == 0 { (3 * most + 1).min(php) } else { 6 * most + 1 };
    let bound = l.max_parts + files + l.max_evidence_parts + l.max_evidence_parts / 2;
    assert!(f.parts.len() <= bound, "{} parts", f.parts.len());
    if f.cancelled == 0 {
        assert!(f.parts.iter().filter(|p| p.rank() <= 1).count() <= php);
    }
    // the parts rule 419 blocks on rank first (cfm_body::rule419)
    assert!(f.parts.iter().all(|p| (p.rank() == 0) == (p.rank() <= 1 && p.rule419())));
}
