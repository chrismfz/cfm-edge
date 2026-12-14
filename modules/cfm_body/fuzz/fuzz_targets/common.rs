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
