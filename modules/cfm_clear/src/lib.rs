//! CFM's clearance cookie (NATIVE-CLEARANCE.md): `check` says whether a token is a valid one
//! for this client, host and scope, and `mint` makes one. The token is the one CFM's daemon
//! (`issueClearanceToken`) makes at a solve and reads too:
//!
//! base64url, without padding, of
//! `{"v":"1","exp":<Unix time>,"ip":..,"host":..,"scope":..,"nonce":..,"hmac":<hex>}`, where
//! `hmac` is HMAC-SHA256 of `v|exp|ip|host|scope|nonce` under the node's secret.
//!
//! A visitor sends the token, so every byte of it is hostile until the HMAC agrees. No panic
//! on any input: this runs in the worker, and one would end it. What a token may look like is
//! narrower than the Lua's reading of JSON (a nested value, a number that is no plain integer
//! or `+` and `/` in the base64 is refused): neither side makes such a token, and only the
//! holder of a good one can write its values that way.

pub mod cookies;

/// More than any token CFM makes: its daemon refuses a Host past 253 bytes at the solve.
pub const MAX_TOKEN: usize = 4096;

/// Why a token is refused, in the order the Lua asks; `Ok` last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Ok = 0,
    Missing = 1,
    MissingSecret = 2,
    BadSig = 3,
    Expired = 4,
    IpMismatch = 5,
    HostMismatch = 6,
    ScopeMismatch = 7,
}

/// SHA-256 of the bytes.
pub type Sha256<'a> = &'a dyn Fn(&[u8]) -> [u8; 32];

/// What a token is bound to, and the secret it is signed with.
#[derive(Clone, Copy, Debug)]
pub struct Bound<'a> {
    pub ip: &'a [u8],
    pub host: &'a [u8],
    pub scope: &'a [u8],
    pub secret: &'a [u8],
}

const V: &[u8] = b"1";

/// The last time a token can carry: 15 digits, all of them whole in the Lua's numbers.
const MAX_EXP: i64 = 999_999_999_999_999;

/// Is `token` valid for `b` at `now` (Unix time)?
pub fn check(token: &[u8], b: &Bound, now: i64, sha: Sha256) -> Verdict {
    if token.is_empty() {
        return Verdict::Missing;
    }
    // an empty key is a key anyone can sign with
    if b.secret.is_empty() {
        return Verdict::MissingSecret;
    }
    if token.len() > MAX_TOKEN {
        return Verdict::BadSig;
    }
    let Some(t) = unbase64(token).and_then(|raw| Token::read(&raw)) else {
        return Verdict::BadSig;
    };
    if t.v != V {
        return Verdict::BadSig;
    }
    if t.exp <= 0 || t.exp <= now {
        return Verdict::Expired;
    }
    if t.ip != b.ip {
        return Verdict::IpMismatch;
    }
    let host = normalize_host(&t.host);
    if host != normalize_host(b.host) {
        return Verdict::HostMismatch;
    }
    if t.scope != b.scope {
        return Verdict::ScopeMismatch;
    }
    // `|` parts the fields in what is signed: no field may hold one
    if trim(&t.nonce).is_empty() || parted(&[&t.ip, &t.host, &t.scope, &t.nonce]) {
        return Verdict::BadSig;
    }
    let Some(mac) = unhex(&t.hmac) else {
        return Verdict::BadSig;
    };
    let want = hmac(b.secret, &payload(t.exp, &t.ip, &host, &t.scope, &t.nonce), sha);
    // every byte is compared, whatever the first ones say
    if mac.iter().zip(&want).fold(0, |d, (a, b)| d | (a ^ b)) != 0 {
        return Verdict::BadSig;
    }
    Verdict::Ok
}

/// A token for `b`, valid until `exp`. None: no secret, no nonce, or no such time.
pub fn mint(b: &Bound, exp: i64, nonce: &[u8], sha: Sha256) -> Option<Vec<u8>> {
    if b.secret.is_empty() || trim(nonce).is_empty() || !(1..=MAX_EXP).contains(&exp) {
        return None;
    }
    let host = normalize_host(b.host);
    if parted(&[b.ip, &host, b.scope, nonce]) {
        return None;
    }
    let mac = hmac(b.secret, &payload(exp, b.ip, &host, b.scope, nonce), sha);
    let mut o = Vec::with_capacity(256 + host.len());
    o.extend_from_slice(b"{\"v\":\"1\",\"exp\":");
    o.extend_from_slice(exp.to_string().as_bytes());
    for (k, v) in [("ip", b.ip), ("host", host.as_slice()), ("scope", b.scope), ("nonce", nonce)] {
        o.extend_from_slice(b",\"");
        o.extend_from_slice(k.as_bytes());
        o.extend_from_slice(b"\":\"");
        quote(&mut o, v);
        o.push(b'"');
    }
    o.extend_from_slice(b",\"hmac\":\"");
    for x in mac {
        o.extend_from_slice(&[HEX[usize::from(x >> 4)], HEX[usize::from(x & 15)]]);
    }
    o.extend_from_slice(b"\"}");
    let t = base64(&o);
    (t.len() <= MAX_TOKEN).then_some(t)
}

/// The host as both sides bind it: lower case, no port, no brackets, no trailing dot. An
/// address with two colons or more and no brackets keeps them all.
pub fn normalize_host(h: &[u8]) -> Vec<u8> {
    let mut h = trim(h);
    h = h.strip_suffix(b".").unwrap_or(h);
    if let Some(inner) = h.strip_prefix(b"[") {
        if let Some(end) = inner.iter().position(|&c| c == b']') {
            h = inner.get(..end).unwrap_or(inner);
        }
    } else if h.iter().filter(|&&c| c == b':').count() == 1 {
        h = h.split(|&c| c == b':').next().unwrap_or(h);
    }
    h.strip_suffix(b".").unwrap_or(h).to_ascii_lowercase()
}

/// Without the blanks C's `isspace` knows, as Lua's `%s`.
fn trim(mut s: &[u8]) -> &[u8] {
    let blank = |c: u8| matches!(c, b' ' | 9..=13);
    while let [c, rest @ ..] = s {
        if !blank(*c) {
            break;
        }
        s = rest;
    }
    while let [rest @ .., c] = s {
        if !blank(*c) {
            break;
        }
        s = rest;
    }
    s
}

fn parted(fields: &[&[u8]]) -> bool {
    fields.iter().any(|f| f.contains(&b'|'))
}

fn payload(exp: i64, ip: &[u8], host: &[u8], scope: &[u8], nonce: &[u8]) -> Vec<u8> {
    [V, exp.to_string().as_bytes(), ip, host, scope, nonce].join(&b'|')
}

/// RFC 2104 over SHA-256.
pub fn hmac(key: &[u8], msg: &[u8], sha: Sha256) -> [u8; 32] {
    let mut k = [0u8; 64];
    let short;
    let key = if key.len() > k.len() {
        short = sha(key);
        &short[..]
    } else {
        key
    };
    k.iter_mut().zip(key).for_each(|(k, b)| *k = *b);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&sha(&inner));
    sha(&outer)
}

const HEX: &[u8; 16] = b"0123456789abcdef";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 32 bytes from 64 hex digits, in either case.
fn unhex(s: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if s.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    for (o, p) in out.iter_mut().zip(s.chunks_exact(2)) {
        if let [a, b] = p {
            *o = digit(*a)? << 4 | digit(*b)?;
        }
    }
    Some(out)
}

/// Base64url, without padding.
pub fn base64(s: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(s.len() / 3 * 4 + 4);
    for c in s.chunks(3) {
        let n = c.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)) << (8 * (3 - c.len()));
        for i in 0..=c.len() {
            o.push(B64[(n >> (18 - 6 * i) & 63) as usize]);
        }
    }
    o
}

fn unbase64(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut o = Vec::with_capacity(s.len() / 4 * 3 + 3);
    let (mut n, mut bits) = (0u32, 0);
    for &c in s {
        let d = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        n = (n << 6 | u32::from(d)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            o.push((n >> bits) as u8);
        }
    }
    Some(o)
}

/// `s` inside a JSON string.
fn quote(o: &mut Vec<u8>, s: &[u8]) {
    for &c in s {
        match c {
            b'"' | b'\\' => o.extend_from_slice(&[b'\\', c]),
            0..=31 | 127 => {
                o.extend_from_slice(b"\\u00");
                o.extend_from_slice(&[HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
            }
            _ => o.push(c),
        }
    }
}

const NAMES: [&[u8]; 7] = [b"v", b"exp", b"ip", b"host", b"scope", b"nonce", b"hmac"];

#[derive(Default)]
struct Token {
    v: Vec<u8>,
    exp: i64,
    ip: Vec<u8>,
    host: Vec<u8>,
    scope: Vec<u8>,
    nonce: Vec<u8>,
    hmac: Vec<u8>,
}

impl Token {
    /// One flat object of strings and plain integers, and nothing after it. A name given twice:
    /// the last one, as both sides' JSON readers take it. A name it does not know is skipped,
    /// but for one of ours in other letter case, which Go's reader would take: refused.
    fn read(raw: &[u8]) -> Option<Token> {
        let mut t = Token::default();
        let mut r = Reader(raw);
        r.take(b'{')?;
        loop {
            let name = r.string()?;
            r.take(b':')?;
            if NAMES.iter().any(|n| name != *n && name.eq_ignore_ascii_case(n)) {
                return None;
            }
            if r.peek()? == b'"' {
                let v = r.string()?;
                match name.as_slice() {
                    b"v" => t.v = v,
                    b"ip" => t.ip = v,
                    b"host" => t.host = v,
                    b"scope" => t.scope = v,
                    b"nonce" => t.nonce = v,
                    b"hmac" => t.hmac = v,
                    b"exp" => return None,
                    _ => {}
                }
            } else {
                let n = r.integer()?;
                match name.as_slice() {
                    b"exp" => t.exp = n,
                    b"v" | b"ip" | b"host" | b"scope" | b"nonce" | b"hmac" => return None,
                    _ => {}
                }
            }
            match r.next()? {
                b',' => {}
                b'}' => break,
                _ => return None,
            }
        }
        r.blanks();
        r.0.is_empty().then_some(t)
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn blanks(&mut self) {
        while let [b' ' | b'\t' | b'\n' | b'\r', rest @ ..] = self.0 {
            self.0 = rest;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.blanks();
        self.0.first().copied()
    }

    /// The next byte, wherever it stands.
    fn byte(&mut self) -> Option<u8> {
        let (&c, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(c)
    }

    fn next(&mut self) -> Option<u8> {
        self.blanks();
        self.byte()
    }

    fn take(&mut self, c: u8) -> Option<()> {
        (self.next()? == c).then_some(())
    }

    /// Digits, 15 at most (`MAX_EXP`), no leading zero.
    fn integer(&mut self) -> Option<i64> {
        self.blanks();
        let n = self.0.iter().take_while(|c| c.is_ascii_digit()).count();
        let (d, rest) = self.0.split_at_checked(n)?;
        if n == 0 || n > 15 || (n > 1 && d.first() == Some(&b'0')) {
            return None;
        }
        self.0 = rest;
        Some(d.iter().fold(0, |v, c| v * 10 + i64::from(c - b'0')))
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        self.take(b'"')?;
        let mut o = Vec::new();
        loop {
            match self.byte()? {
                b'"' => return Some(o),
                b'\\' => match self.byte()? {
                    c @ (b'"' | b'\\' | b'/') => o.push(c),
                    b'b' => o.push(8),
                    b'f' => o.push(12),
                    b'n' => o.push(b'\n'),
                    b'r' => o.push(b'\r'),
                    b't' => o.push(b'\t'),
                    b'u' => {
                        let c = char::from_u32(self.unicode()?)?;
                        o.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                    _ => return None,
                },
                0..=31 => return None,
                c => o.push(c),
            }
        }
    }

    /// After `\u`: four hex digits, and the other half where they are half a pair.
    fn unicode(&mut self) -> Option<u32> {
        let hi = self.hex4()?;
        if !(0xd800..0xdc00).contains(&hi) {
            return Some(hi);
        }
        if self.byte()? != b'\\' || self.byte()? != b'u' {
            return None;
        }
        let lo = self.hex4()?;
        (0xdc00..0xe000).contains(&lo).then(|| 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
    }

    fn hex4(&mut self) -> Option<u32> {
        (0..4).try_fold(0, |n, _| Some(n << 4 | (self.byte()? as char).to_digit(16)?))
    }
}
