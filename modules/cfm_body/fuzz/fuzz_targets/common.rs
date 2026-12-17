// Shared by the fuzz targets: the input layout and the summary-line check.

pub const CTS: &[&[u8]] = &[
    b"multipart/form-data; boundary=b",
    b"multipart/form-data; boundary=----WebKitFormBoundaryX7",
    b"multipart/form-data; boundary=\"q;b\"",
    b"multipart/form-data",
    b"application/x-www-form-urlencoded",
    b"application/json",
    b"",
];

/// Input: byte 0 picks a Content-Type (past the table: the bytes up to the
/// first LF are the Content-Type); byte 1 is the number of cuts (0-7), then
/// two bytes per cut; the rest is the body. Returns (ct, body, cut offsets,
/// the first cut's raw value: the ffi target's buffer size, not bounded by the
/// body's length).
pub fn split(data: &[u8]) -> Option<(Vec<u8>, &[u8], Vec<usize>, usize)> {
    let (&sel, mut rest) = data.split_first()?;
    let ct = if (sel as usize) < CTS.len() {
        CTS[sel as usize].to_vec()
    } else {
        let nl = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
        let ct = rest[..nl].to_vec();
        rest = rest.get(nl + 1..).unwrap_or(&[]);
        ct
    };
    let (&k, mut rest) = rest.split_first().unwrap_or((&0, &[]));
    let mut raw = Vec::new();
    for _ in 0..(k % 8) {
        if rest.len() < 2 {
            break;
        }
        raw.push(u16::from_le_bytes([rest[0], rest[1]]) as usize);
        rest = &rest[2..];
    }
    let first_raw = raw.first().copied().unwrap_or(4096);
    let mut cuts: Vec<usize> = raw.into_iter().map(|c| c % (rest.len() + 1)).collect();
    cuts.sort_unstable();
    Some((ct, rest, cuts, first_raw))
}

pub fn chunks<'a>(body: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut at = 0;
    for &c in cuts {
        out.push(&body[at..c]);
        at = c;
    }
    out.push(&body[at..]);
    out
}

/// The summary is one log field: printable ASCII and single spaces only, its
/// head is `enc= bytes= n= closed= past=`, and each part token is
/// `F|f:name:ext:ct:class:size[flags]` with no `:` inside a field.
pub fn check_summary(s: &str, bytes: u64) {
    assert!(
        s.bytes().all(|c| (0x21..0x7f).contains(&c) || c == b' '),
        "non-printable byte in {s:?}"
    );
    assert!(!s.contains("  ") && !s.ends_with(' '), "empty token in {s:?}");
    let toks: Vec<&str> = s.split(' ').collect();
    assert!(toks.len() >= 5, "{s:?}");
    let head = ["enc", "bytes", "n", "closed", "past"];
    for (t, k) in toks.iter().zip(head) {
        assert!(t.starts_with(&format!("{k}=")), "head {t:?} in {s:?}");
    }
    assert_eq!(toks[1], format!("bytes={bytes}"));
    for t in &toks[5..] {
        // a hit list may hold "!name:<hits>": cut it off first
        let t = t.split("!name:").next().unwrap();
        let f: Vec<&str> = t.split(':').collect();
        assert_eq!(f.len(), 6, "part token {t:?} in {s:?}");
        assert!(f[0] == "F" || f[0] == "f", "{t:?}");
        assert!(f[2] == "-" || f[2].starts_with('.'), "ext {t:?}");
        assert!(
            f[3] == "-" || f[3].bytes().all(|c| c.is_ascii_graphic() && c != b':'),
            "ct {t:?}"
        );
        assert!(f[5].bytes().next().is_some_and(|c| c.is_ascii_digit()), "size {t:?}");
    }
}

/// `summary_max` within its budget: whole part tokens only (check_summary on
/// the line without its tail), the parts in body order, `drop=` the parts left
/// out, `hidden=` those with evidence plus the unkept ones, and no part with
/// evidence dropped while a plain one is listed.
pub fn check_summary_max(f: &cfm_body::Facts, max: usize) {
    let full = f.summary();
    let s = f.summary_max(max);
    if full.len() <= max && f.unkept_evidence == 0 {
        assert_eq!(s, full);
        return;
    }
    let head_len = full.split(' ').take(5).map(|t| t.len() + 1).sum::<usize>() - 1;
    assert!(s.len() <= max.max(head_len + 54), "{} bytes over {max}", s.len());
    let mut toks: Vec<&str> = s.split(' ').collect();
    let hidden: u64 = toks.pop().and_then(|t| t.strip_prefix("hidden=")).unwrap().parse().unwrap();
    let drop: u64 = toks.pop().and_then(|t| t.strip_prefix("drop=")).unwrap().parse().unwrap();
    let body = toks.join(" ");
    check_summary(&body, f.bytes);
    let listed: Vec<&str> = toks[5..].to_vec();
    assert_eq!(listed.len() as u64 + drop, f.parts.len() as u64);
    // the listed tokens are the parts' own, in body order
    let all: Vec<String> = f.parts.iter().map(|p| {
        let one = cfm_body::Facts { parts: vec![p.clone()], ..f.clone() };
        one.summary().split(' ').skip(5).collect::<Vec<_>>().join(" ")
    }).collect();
    let mut j = 0;
    let mut kept = vec![false; all.len()];
    for t in &listed {
        while j < all.len() && all[j] != *t {
            j += 1;
        }
        assert!(j < all.len(), "token {t:?} not a part, or out of order");
        kept[j] = true;
        j += 1;
    }
    let dropped_ev = f.parts.iter().zip(&kept).filter(|(p, k)| !**k && p.evidence()).count() as u64;
    assert_eq!(hidden, dropped_ev + f.unkept_evidence);
    // a part with evidence is dropped only when it does not fit even with
    // nothing but the evidence kept (the fill is greedy: a token too long for
    // the room left is skipped, a later shorter one may still fit)
    let room = max.saturating_sub(head_len + " drop= hidden=".len() + 2 * 20);
    let kept_ev: usize = f.parts.iter().zip(&all).zip(&kept)
        .filter(|((p, _), k)| **k && p.evidence())
        .map(|((_, t), _)| t.len() + 1)
        .sum();
    for ((p, t), k) in f.parts.iter().zip(&all).zip(&kept) {
        if !*k && p.evidence() {
            assert!(kept_ev + t.len() + 1 > room, "evidence {t:?} dropped with room left");
        }
    }
}
