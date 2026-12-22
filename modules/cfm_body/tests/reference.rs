//! An urlencoded body against the plain way to read it: every pair scanned by
//! a scanner of its own, then the caps applied. The scanner reuses one sink and
//! its buffers from pair to pair and counts most pairs without listing them
//! (`only_counted`); nothing of one pair may show in another (review,
//! 2026-12-22: with the resets removed one by one, no other test failed).
mod common;
use cfm_body::{Facts, Limits, Part, Policy, Scanner};
use common::*;

const UE: &[u8] = b"application/x-www-form-urlencoded";

fn read(body: &[u8], limits: &Limits, chunk: usize) -> Facts {
    let mut s = Scanner::new(needles(), UE, limits.clone(), Policy::default());
    for c in body.chunks(chunk) {
        s.feed(c);
    }
    s.finish()
}

fn plain(body: &[u8], l: &Limits) -> (Vec<Part>, u64, u64, Vec<(u16, u32)>, bool) {
    let (mut parts, mut n, mut unkept) = (Vec::new(), 0u64, 0u64);
    let (mut taken, mut totals, mut past) = ([0usize; 4], std::collections::BTreeMap::new(), false);
    let mut at = 0u64;
    for pair in body.split(|&c| c == b'&') {
        let one = Limits {
            max_parts: 1,
            ..l.clone()
        };
        let mut f = read(if pair.is_empty() { b"&" } else { pair }, &one, usize::MAX);
        let mut p = f.parts.remove(0);
        if pair.is_empty() {
            f.totals.clear();
        }
        for h in &mut p.hits {
            h.raw_end += at;
        }
        p.raw_start += at;
        at += pair.len() as u64 + 1;
        n += 1;
        past |= f.past;
        for (id, c) in f.totals {
            *totals.entry(id).or_insert(0) += c;
        }
        let r = p.rank() as usize;
        let room = match r {
            _ if parts.len() < l.max_parts => true,
            2 => taken[2] < l.max_evidence_parts,
            3 => taken[3] < l.max_evidence_parts / 2,
            _ => false,
        };
        if room {
            if parts.len() >= l.max_parts {
                taken[r] += 1;
            }
            parts.push(p);
        } else if p.evidence() {
            unkept += 1;
        }
    }
    (parts, n, unkept, totals.into_iter().collect(), past)
}

#[test]
fn no_pair_shows_in_another() {
    let toks: [&[u8]; 28] = [
        b"&",
        b"&",
        b"&",
        b"&",
        b"=",
        b"=",
        b"a",
        b"b=c",
        b"<?=",
        b"<?php",
        b"$x",
        b"%3C%3f",
        b"php",
        b"+",
        b"%",
        b"%4",
        b"system(",
        b"$_GET[1]",
        b"O:3:\"",
        b"PK%03%04",
        b"BZh",
        b"[",
        b"]",
        b"  ",
        b"%00",
        b"<? ",
        b"echo ",
        b"\xff\xd8\xffzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ];
    let mut rng = Rng(0x51_7C_C1_B7);
    for i in 0..30_000 {
        let mut body = b"z".to_vec();
        for _ in 0..rng.below(if i % 40 == 0 { 400 } else { 50 }) {
            body.extend_from_slice(toks[rng.below(toks.len())]);
        }
        if i % 25 == 0 {
            // a value past the bytes that name the class
            body.extend_from_slice(&[b'y'; 600]);
            body.extend_from_slice(b"<?php &q=1&");
        }
        let l = Limits {
            max_parts: rng.below(6),
            max_evidence_parts: [0, 2, 4, 32][rng.below(4)],
            window: if rng.below(4) == 0 { 0 } else { u64::MAX },
            ..Limits::default()
        };
        let f = read(&body, &l, [1, 2, 7, 4096][rng.below(4)]);
        let (parts, n, unkept, totals, past) = plain(&body, &l);
        let show = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(f.parts, parts, "{l:?} {show:?}");
        assert_eq!(
            (f.n_parts as u64, f.unkept_evidence, f.past),
            (n, unkept, past),
            "{l:?} {show:?}"
        );
        assert_eq!(f.totals, totals, "{l:?} {show:?}");
    }
}
