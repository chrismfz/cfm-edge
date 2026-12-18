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
/// the line without its tail), each a part's own token or its compact one, in
/// body order; `drop=` the kept parts left out, `hidden=` those with evidence
/// plus the unkept ones; and a part with evidence is dropped only when it did
/// not fit after every kept part of its rank or a lower one (Part::rank).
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
    check_summary(&toks.join(" "), f.bytes);
    let listed: Vec<&str> = toks[5..].to_vec();
    assert_eq!(listed.len() as u64 + drop, f.parts.len() as u64);
    let mut j = 0;
    let mut kept: Vec<Option<usize>> = vec![None; f.parts.len()];
    for t in &listed {
        // a part's own token, or its compact one for the files PHP reads
        // (ranks 0 and 1) only
        let is = |p: &cfm_body::Part| p.token() == *t || (p.rank() <= 1 && p.token_compact() == *t);
        while j < f.parts.len() && !is(&f.parts[j]) {
            j += 1;
        }
        assert!(j < f.parts.len(), "token {t:?} not a part's, or out of order");
        kept[j] = Some(t.len());
        j += 1;
    }
    let dropped_ev = f.parts.iter().zip(&kept).filter(|(p, k)| k.is_none() && p.evidence()).count() as u64;
    assert_eq!(hidden, dropped_ev + f.unkept_evidence);
    let room = max.saturating_sub(head_len + " drop= hidden=".len() + 2 * 20);
    // every rank-0 token in the line, read back as CFM's parse_body_facts
    // reads it (class, extension, ~mm, content markers), still satisfies
    // rule 419: a compact token must not drop what the rule decides on
    for (p, k) in f.parts.iter().zip(&kept) {
        if k.is_some() && p.rank() == 0 {
            let t = if listed.contains(&p.token().as_str()) { p.token() } else { p.token_compact() };
            assert!(token_rule419(&t), "a rank-0 token rule 419 no longer blocks on: {t:?}");
        }
    }
    // a part rule 419 blocks on (rank 0) is in the line whenever there is one
    // and the room holds its compact token: one is all the rule needs
    let r0: Vec<&cfm_body::Part> = f.parts.iter().filter(|p| p.rank() == 0).collect();
    if let Some(min) = r0.iter().map(|p| p.token_compact().len()).min() {
        if min < room {
            assert!(
                f.parts.iter().zip(&kept).any(|(p, k)| k.is_some() && p.rank() == 0),
                "no rank-0 part in the line though one fits"
            );
        }
    }
    for (p, k) in f.parts.iter().zip(&kept) {
        if k.is_some() || !p.evidence() {
            continue;
        }
        let r = p.rank();
        let before: usize = f.parts.iter().zip(&kept)
            .filter(|(q, k)| k.is_some() && q.rank() <= r)
            .map(|(_, k)| k.unwrap() + 1)
            .sum();
        let len = if r <= 1 { p.token_compact().len().min(p.token().len()) } else { p.token().len() };
        assert!(before + len + 1 > room, "rank {r} {:?} dropped with room left", p.token());
    }
}

/// The class, extension, `~mm` and content markers a part token says, read
/// step by step as CFM's Lua `parse_bf_part` reads them
/// (`^([Ff]):([^:]*):([^:]*):([^:]*):([^:]*):(%d+)(.*)$`, then `+`, `~mm`,
/// `~av` in that order, then `!name:` and the content markers), run through
/// rule 419. Unreadable is false: a token Lua cannot read blocks nothing.
pub fn token_rule419(t: &str) -> bool {
    let f: Vec<&str> = t.splitn(6, ':').collect();
    if f.len() < 6 || !(f[0] == "F" || f[0] == "f") {
        return false;
    }
    let last = f[5];
    let digits = last.bytes().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return false;
    }
    let mut rest = &last[digits..];
    if let Some(r) = rest.strip_prefix('+') {
        rest = r;
    }
    let mm = rest.starts_with("~mm");
    if mm {
        rest = &rest[3..];
    }
    if let Some(r) = rest.strip_prefix("~av") {
        rest = r;
    }
    let body = rest.split("!name:").next().unwrap();
    let hits: Vec<&str> = body.strip_prefix('!').map(|h| h.split('+').filter(|m| !m.is_empty()).collect()).unwrap_or_default();
    let ext = if f[2] == "-" { None } else { f[2].get(1..) };
    cfm_body::rule419(f[4], ext, mm, &hits)
}
