//! The two keys CFM's daemon lists by that are made of what a client sent: the fingerprint's id
//! and the user agent's one form. Both are a second copy of the daemon's, held to it by a file
//! of vectors each (`tests/tls_id.txt`, `tests/ua_norm.txt`; CFM has the same).

/// The longest tuple the daemon reads.
const MAX_TUPLE: usize = 2048;

fn trim(s: &[u8]) -> &[u8] {
    // (what Lua's %s matches: ASCII only, as CFM's trimASCIISpace)
    let ws = |c: &u8| matches!(c, b' ' | 9..=13);
    let a = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
    let b = s.iter().rposition(|c| !ws(c)).map_or(a, |i| i + 1);
    s.get(a..b).unwrap_or_default()
}

/// RFC 8701's code points as nginx prints them: `0x?a?a`, both bytes alike.
fn grease(tok: &[u8]) -> bool {
    match tok {
        [b'0', b'x' | b'X', h1, l1, h2, l2] => {
            l1.eq_ignore_ascii_case(&b'a')
                && l2.eq_ignore_ascii_case(&b'a')
                && h1.is_ascii_hexdigit()
                && h1.eq_ignore_ascii_case(h2)
        }
        _ => false,
    }
}

/// The id of a `$cfm_tls_tuple` (CFM's `internal/tlsfp`: the first 4 bytes of a SHA-256 over
/// `1|version|ciphers|curves|alpn`, GREASE left out). None: not such a tuple.
pub fn fingerprint(tuple: &[u8], sha256: impl Fn(&[u8]) -> Option<[u8; 32]>) -> Option<u32> {
    let t = trim(tuple);
    let safe = |c: &u8| c.is_ascii_alphanumeric() || b".-_:/,+|".contains(c);
    if t.is_empty() || t.len() > MAX_TUPLE || !t.iter().all(safe) {
        return None;
    }
    let mut f = t.split(|&c| c == b'|');
    if f.next() != Some(b"1") {
        return None;
    }
    let version = f.next().filter(|v| !v.is_empty())?;
    let mut s = Vec::with_capacity(t.len());
    s.extend(b"1|");
    s.extend(version);
    for _ in 0..2 {
        s.push(b'|');
        let list = f.next().unwrap_or_default();
        let mut first = true;
        for tok in list.split(|&c| c == b':').filter(|tok| !grease(tok)) {
            if !first {
                s.push(b':');
            }
            s.extend(tok);
            first = false;
        }
    }
    s.push(b'|');
    s.extend(f.next().unwrap_or_default());
    let h = sha256(&s)?;
    Some(u32::from_be_bytes([h[0], h[1], h[2], h[3]]))
}

/// What says that a part of a browser-like user agent names a bot (CFM's `botMarkers`).
const BOTS: [&[u8]; 14] = [
    b"bot", b"spider", b"crawl", b"agent", b"fetch", b"externalhit", b"scrap", b"preview", b"embed", b"monitor",
    b"checker", b"indexer", b"googleother", b"google-inspectiontool",
];

/// Up to the first `/`, `;`, `(`, space or tab (and no other white space).
fn token(s: &[u8]) -> &[u8] {
    s.split(|c| b"/; \t(".contains(c)).next().unwrap_or_default()
}

/// The first token of a part of `group` that names a bot.
fn bot(group: &[u8]) -> Option<&[u8]> {
    group
        .split(|c| b";,()".contains(c))
        .map(|p| token(trim(p)))
        .find(|t| BOTS.iter().any(|m| t.windows(m.len()).any(|w| w == *m)))
}

/// The user agent's one form (CFM's `NormalizeUA`): the bot a browser-like one names, else its
/// first word, lower case; `-` for none.
pub fn user_agent(ua: &[u8]) -> Vec<u8> {
    let s = trim(ua).to_ascii_lowercase();
    if s.is_empty() || s == b"-" {
        return b"-".to_vec();
    }
    match token(&s) {
        b"" => return b"-".to_vec(),
        b"mozilla" => (),
        t => return t.to_vec(),
    }
    // every outermost "( )", one that is never closed to the end
    let (mut depth, mut from) = (0usize, 0);
    for (i, c) in s.iter().enumerate() {
        match c {
            b'(' => {
                if depth == 0 {
                    from = i + 1;
                }
                depth += 1;
            }
            b')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(t) = bot(&s[from..i]) {
                        return t.to_vec();
                    }
                }
            }
            _ => (),
        }
    }
    if depth > 0 {
        if let Some(t) = bot(&s[from..]) {
            return t.to_vec();
        }
    }
    b"mozilla".to_vec()
}
