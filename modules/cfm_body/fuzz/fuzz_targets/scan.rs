//! The scanner never panics, reads every byte, gives the same facts however the
//! body is cut into chunks, and writes a well-formed summary line, whole or
//! within a budget (summary_max).
#![no_main]
use cfm_body::markers::Needles;
use cfm_body::{Facts, Limits, Policy, Scanner};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

#[path = "common.rs"]
mod common;

fn needles() -> &'static Needles {
    static N: OnceLock<Needles> = OnceLock::new();
    N.get_or_init(Needles::new)
}

fn run(ct: &[u8], chunks: &[&[u8]]) -> Facts {
    let mut s = Scanner::new(needles(), ct, Limits::default(), Policy::default());
    for c in chunks {
        s.feed(c);
    }
    s.finish()
}

fuzz_target!(|data: &[u8]| {
    let Some((ct, body, cuts, _)) = common::split(data) else { return };
    let whole = run(&ct, &[body]);
    assert_eq!(whole.bytes, body.len() as u64);
    assert!(whole.n_parts >= whole.parts.len() as u64);
    let l = Limits::default();
    // past max_parts: the files PHP reads with evidence (rank 0, at most
    // php_max_file_uploads), and the rank-1 / rank-2 quotas
    let bound = l.max_parts + l.php_max_file_uploads as usize + l.max_evidence_parts + l.max_evidence_parts / 2;
    assert!(whole.parts.len() <= bound, "{} parts", whole.parts.len());
    assert!(whole.parts.iter().filter(|p| p.rank() == 0).count() <= l.php_max_file_uploads as usize);
    let cut = run(&ct, &common::chunks(body, &cuts));
    assert_eq!(cut, whole, "cuts {cuts:?}");
    if body.len() <= 512 {
        let bytewise: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(run(&ct, &bytewise), whole, "byte by byte");
    }
    common::check_summary(&whole.summary(), whole.bytes);
    for max in [0, 120, 600, 4096] {
        common::check_summary_max(&whole, max);
    }
});
