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
/// The head's tokens: enc, bytes, n, closed, past, and pm=1 after past=1.
pub fn head_toks(s: &str) -> usize {
    let mut opt = s.split(' ').skip(5).peekable();
    5 + usize::from(opt.next_if_eq(&"pm=1").is_some()) + usize::from(opt.next_if_eq(&"glued=1").is_some())
}

/// Each marker's `past_` entry in its part's full token says exactly what
/// the scan recorded: some occurrence ended past the window.
pub fn check_past(f: &cfm_body::Facts) {
    for p in &f.parts {
        let t = p.token();
        let t = t.split("!name:").next().unwrap();
        let m: Vec<&str> = t.split_once('!').map(|(_, m)| m.split('+').collect()).unwrap_or_default();
        for h in &p.hits {
            let entry = format!("past_{}", h.name());
            assert_eq!(m.contains(&entry.as_str()), h.past, "{entry} in {t:?}");
            assert!(!h.past || f.past, "a past marker in a body that is not past: {t:?}");
        }
        // the compact token keeps a past PHP-context marker when the part
        // has one the rules count (review 2026-12-20: early webshell names
        // took the slot of a late <?php)
        let names: Vec<&str> = p.hits.iter().map(|h| h.name()).collect();
        let call = names.iter().any(|n| cfm_body::php_call(n));
        let sg = names.iter().any(|n| n.starts_with("sg_"));
        let counts = |n: &str| {
            let echo = matches!(n, "php_echo" | "php_echo_pct");
            n != "php_short" && cfm_body::php_context(n) && (!echo || call || sg)
        };
        if p.hits.iter().any(|h| h.past && counts(h.name())) {
            let c = p.token_compact();
            let m: Vec<&str> = c.split_once('!').map(|(_, m)| m.split('+').collect()).unwrap_or_default();
            assert!(
                m.iter().any(|n| n.strip_prefix("past_").is_some_and(counts)),
                "compact {c:?} lost the past context marker of {:?}",
                p.token()
            );
        }
        // ... and some past_ entry whenever the part has one: without it rule
        // 418 only logs (review 2026-12-22: the ninth marker was the past one)
        let c = p.token_compact();
        let past = c.split('!').nth(1).is_some_and(|m| m.split('+').any(|n| n.starts_with("past_")));
        assert_eq!(past, p.hits.iter().any(|h| h.past), "compact {c:?} of {:?}", p.token());
        assert!(!p.rule418() || token_rule418(&c), "compact {c:?} is not 418's: {:?}", p.token());
    }
}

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
    // pm=1 follows past=1, and only past=1 (2026-12-20)
    let pm = toks.get(5) == Some(&"pm=1");
    assert_eq!(pm, toks[4] == "past=1", "pm=1 iff past=1: {s:?}");
    for t in &toks[head_toks(s)..] {
        // a hit list may hold "!name:<hits>": cut it off first
        let t = t.split("!name:").next().unwrap();
        // past_<marker> entries: only with pm=1, after every marker, each
        // naming a marker the part lists
        if let Some((_, m)) = t.split_once('!') {
            let m: Vec<&str> = m.split('+').collect();
            let first = m.iter().position(|n| n.starts_with("past_")).unwrap_or(m.len());
            assert!(first == m.len() || pm, "past_ without pm=1: {t:?} in {s:?}");
            for n in &m[first..] {
                let base = n.strip_prefix("past_").unwrap_or_else(|| panic!("a marker after past_: {t:?}"));
                assert!(m[..first].contains(&base), "{n} names no listed marker: {t:?}");
            }
        }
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
/// not fit after every kept part of its rank or a lower one (Part::rank), the
/// first file rule 418 blocks on aside.
pub fn check_summary_max(f: &cfm_body::Facts, max: usize) {
    let full = f.summary();
    let s = f.summary_max(max);
    if full.len() <= max && f.unkept_evidence == 0 {
        assert_eq!(s, full);
        return;
    }
    let head_len = full.split(' ').take(head_toks(&full)).map(|t| t.len() + 1).sum::<usize>() - 1;
    assert!(s.len() <= max.max(head_len + 54), "{} bytes over {max}", s.len());
    let mut toks: Vec<&str> = s.split(' ').collect();
    let hidden: u64 = toks.pop().and_then(|t| t.strip_prefix("hidden=")).unwrap().parse().unwrap();
    let drop: u64 = toks.pop().and_then(|t| t.strip_prefix("drop=")).unwrap().parse().unwrap();
    check_summary(&toks.join(" "), f.bytes);
    let listed: Vec<&str> = toks[head_toks(&s)..].to_vec();
    assert_eq!(listed.len() as u64 + drop, f.parts.len() as u64);
    // a part's own token, or its compact one for the files PHP reads (ranks 0
    // and 1) only
    let own: Vec<[String; 2]> = f.parts.iter()
        .map(|p| [p.token(), if p.rank() <= 1 { p.token_compact() } else { p.token() }])
        .collect();
    let next = |t: &str, j: usize| (j..own.len()).find(|&j| own[j].iter().any(|o| o == t));
    let rest_fits = |ts: &[&str], j: usize| ts.iter().try_fold(j, |j, t| next(t, j).map(|j| j + 1)).is_some();
    let mut j = 0;
    let mut kept: Vec<Option<usize>> = vec![None; f.parts.len()];
    for (k, t) in listed.iter().enumerate() {
        // two parts may read the same (an empty file whose name says something,
        // compact, and one whose name says nothing): the lower rank was written
        // first
        let mut best: Option<usize> = None;
        while let Some(i) = next(t, j) {
            if !rest_fits(&listed[k + 1..], i + 1) {
                break;
            }
            if best.is_none_or(|b| f.parts[i].rank() < f.parts[b].rank()) {
                best = Some(i);
            }
            j = i + 1;
        }
        let i = best.unwrap_or_else(|| panic!("token {t:?} not a part's, or out of order"));
        kept[i] = Some(t.len());
        j = i + 1;
    }
    let dropped_ev = f.parts.iter().zip(&kept).filter(|(p, k)| k.is_none() && p.evidence()).count() as u64;
    assert_eq!(hidden, dropped_ev + f.unkept_evidence);
    let room = max.saturating_sub(head_len + " drop= hidden=".len() + 2 * 20);
    // every rank-0 token in the line, read back as the WAF engine (cfm_waf's facts.rs)
    // reads it (class, extension, ~mm, content markers), still satisfies
    // rule 419: a compact token must not drop what the rule decides on
    for (p, k) in f.parts.iter().zip(&kept) {
        if k.is_some() && p.rank() == 0 {
            let t = if listed.contains(&p.token().as_str()) { p.token() } else { p.token_compact() };
            assert!(token_rule419(&t), "a rank-0 token rule 419 no longer blocks on: {t:?}");
        }
        if k.is_some() && p.rule418() {
            let t = if listed.contains(&p.token().as_str()) { p.token() } else { p.token_compact() };
            assert!(token_rule418(&t), "a token rule 418 no longer blocks on: {t:?}");
        }
    }
    // a part rule 419 blocks on (rank 0) is in the line whenever there is one
    // and the room holds its compact token: one is all the rule needs
    let r0: Vec<&cfm_body::Part> = f.parts.iter().filter(|p| p.rank() == 0).collect();
    if let Some(min) = r0.iter().map(|p| p.token_compact().len()).min() {
        // (summary_max gives a rank up after LINE_MISSES that do not fit)
        if min < room && r0.len() <= cfm_body::LINE_MISSES {
            assert!(
                f.parts.iter().zip(&kept).any(|(p, k)| k.is_some() && p.rank() == 0),
                "no rank-0 part in the line though one fits"
            );
        }
    }
    // ... and so is a file rule 418 blocks on, after one of those: a vhost may
    // exclude 419, and its files must not have taken the room (2026-12-22)
    let longest = |of: &dyn Fn(&cfm_body::Part) -> bool| {
        f.parts.iter().zip(&kept).filter(|(p, _)| of(p)).filter_map(|(_, k)| *k).max().map_or(0, |n| n + 1)
    };
    let r418: Vec<&cfm_body::Part> = f.parts.iter().filter(|p| p.rule418() && p.rank() <= 1).collect();
    if let Some(min) = r418.iter().map(|p| p.token_compact().len()).min() {
        if longest(&|p| p.rank() == 0) + min < room && r418.len() <= cfm_body::LINE_MISSES {
            assert!(
                f.parts.iter().zip(&kept).any(|(p, k)| k.is_some() && p.rank() <= 1 && p.rule418()),
                "no file rule 418 blocks on in the line though one fits"
            );
        }
    }
    let one418 = longest(&|p| p.rank() == 1 && p.rule418());
    for (p, k) in f.parts.iter().zip(&kept) {
        if k.is_some() || !p.evidence() {
            continue;
        }
        let r = p.rank();
        // (the places summary_max walks: only rank 1 sets 418's files apart)
        let group = |q: &cfm_body::Part| {
            q.rank() == r && q.inside == p.inside && (r != 1 || q.rule418() == p.rule418())
        };
        let missed = f.parts.iter().zip(&kept)
            .take_while(|(q, _)| !std::ptr::eq(*q, p))
            .filter(|(q, k)| k.is_none() && group(q))
            .count();
        if missed >= cfm_body::LINE_MISSES {
            continue;
        }
        let before: usize = f.parts.iter().zip(&kept)
            .filter(|(q, k)| k.is_some() && q.rank() <= r)
            .map(|(_, k)| k.unwrap() + 1)
            .sum::<usize>()
            // the one file of rule 418's written ahead of the rest of rank 0
            + if r == 0 { one418 } else { 0 };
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
    token_read(t).is_some_and(|(class, ext, mm, hits)| cfm_body::rule419(class, ext, mm, &hits))
}

/// The same for rule 418's block: a file with a `past_` marker.
pub fn token_rule418(t: &str) -> bool {
    t.starts_with("F:")
        && token_read(t).is_some_and(|(class, _, _, hits)| {
            hits.iter().any(|h| h.starts_with("past_")) && cfm_body::rule418(class, &hits)
        })
}

fn token_read(t: &str) -> Option<(&str, Option<&str>, bool, Vec<&str>)> {
    let f: Vec<&str> = t.splitn(6, ':').collect();
    if f.len() < 6 || !(f[0] == "F" || f[0] == "f") {
        return None;
    }
    let last = f[5];
    let digits = last.bytes().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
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
    Some((f[4], ext, mm, hits))
}
