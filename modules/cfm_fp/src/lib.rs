//! cfm-fp: the fingerprints of a TLS ClientHello, as CFM's `cfm_ja4.lua` computed
//! them (NATIVE-FP.md; that file is now `tests/cfm_ja4.lua`). [`compute`] is its
//! `hello()` and `lookup()` for one connection:
//!
//! - `ja4`: the standard JA4 (FoxIO, BSD 3-Clause);
//! - `ja4n`: the same without pre_shared_key (41) and early_data (42), so a
//!   browser reads the same fresh and resumed. CFM's own variant, not FoxIO's
//!   JA4N (that one is of NTP);
//! - `qtp`: CFM's own fingerprint of quic_transport_parameters (57).
//!
//! The values stay the Lua's byte for byte (`tests/lua.rs` runs it): where it
//! read odd bytes in an odd way, so does this.
//!
//! The input is a client's, before any check. No dependency, no `unsafe`, no
//! panic on any input; no hello past [`MAX_HELLO`] is read.
//! The crate has no SHA-256: the caller gives one.

#![forbid(unsafe_code)]

pub mod tls;

/// SHA-256; `None` when it failed, and then the value that needed it is not
/// reported (the qtp alone, or all of them).
pub type Sha256<'a> = &'a dyn Fn(&[u8]) -> Option<[u8; 32]>;

/// The most bytes of ciphers and extensions together that are read, the Lua's
/// bound too. A browser's hello is about 2 KB; a larger one than this has no
/// fingerprint.
pub const MAX_HELLO: usize = 8192;

pub const JA4_LEN: usize = 36;
pub const QTP_LEN: usize = 28;

/// What the server read of a ClientHello. After a HelloRetryRequest there is a
/// second one: the connection's fingerprint is the first's (NATIVE-FP.md).
///
/// From OpenSSL: a hello without extensions gives a NULL pointer with length
/// 0, which is `&[]` here and never `slice::from_raw_parts`.
#[derive(Clone, Copy, Debug)]
pub struct Hello<'a> {
    /// the cipher list as sent, two bytes each
    pub ciphers: &'a [u8],
    /// the extensions block as sent, without its own length: (type, length,
    /// data)*. Every extension, those OpenSSL does not know too
    /// (`patches/openssl/0001`)
    pub extensions: &'a [u8],
    pub legacy_version: u16,
    /// `SSL_client_hello_isv2`: its ciphers are of three bytes, so it has no
    /// fingerprint
    pub sslv2: bool,
    /// the connection is QUIC. The transport's word, never the hello's: any
    /// TCP client can send extension 57
    pub quic: bool,
}

/// All ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub ja4: [u8; JA4_LEN],
    pub ja4n: [u8; JA4_LEN],
    /// `None` over TCP, without a well-formed extension 57, or when its hash
    /// failed
    pub qtp: Option<[u8; QTP_LEN]>,
}

const SERVER_NAME: u16 = 0;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const PRE_SHARED_KEY: u16 = 41;
const EARLY_DATA: u16 = 42;
const SUPPORTED_VERSIONS: u16 = 43;
const QUIC_TRANSPORT_PARAMETERS: u16 = 57;

const NO_HASH: [u8; 12] = *b"000000000000";

/// The hello's fingerprints; `None` when it is malformed or past [`MAX_HELLO`].
pub fn compute(hello: &Hello, sha256: Sha256) -> Option<Fingerprint> {
    if hello.ciphers.len().saturating_add(hello.extensions.len()) > MAX_HELLO {
        return None;
    }
    if hello.sslv2 || hello.ciphers.is_empty() || hello.ciphers.len() % 2 != 0 {
        return None;
    }
    let mut ciphers: Vec<u16> = u16s(hello.ciphers).filter(|&c| !is_grease(c)).collect();
    ciphers.sort_unstable();

    let mut types = Vec::new();
    // of a repeated extension the first counts
    let (mut sni, mut alpn, mut sigalgs, mut versions, mut quic) = (None, None, None, None, None);
    let mut rest = hello.extensions;
    while !rest.is_empty() {
        let (head, tail) = rest.split_at_checked(4)?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[2], head[3]]);
        let (data, tail) = tail.split_at_checked(usize::from(len))?;
        rest = tail;
        let slot = match kind {
            SERVER_NAME => Some(&mut sni),
            ALPN => Some(&mut alpn),
            SIGNATURE_ALGORITHMS => Some(&mut sigalgs),
            SUPPORTED_VERSIONS => Some(&mut versions),
            QUIC_TRANSPORT_PARAMETERS => Some(&mut quic),
            _ => None,
        };
        if let Some(slot) = slot {
            slot.get_or_insert(data);
        }
        if !is_grease(kind) {
            types.push(kind);
        }
    }
    types.sort_unstable();

    let first = First {
        quic: hello.quic,
        version: version(versions, hello.legacy_version),
        sni: sni.is_some(),
        ciphers: ciphers.len(),
        alpn: alpn_ends(alpn),
    };
    let b = if ciphers.is_empty() { NO_HASH } else { hash12(&hex_list(&ciphers), sha256)? };
    let sigalgs: Vec<u16> =
        u16s(sigalgs.and_then(|s| s.get(2..)).unwrap_or_default()).filter(|&s| !is_grease(s)).collect();

    let ja4 = ja4(&first, &b, &types, &sigalgs, sha256)?;
    let all = types.len();
    types.retain(|&t| t != PRE_SHARED_KEY && t != EARLY_DATA);
    let ja4n = if types.len() == all { ja4 } else { self::ja4(&first, &b, &types, &sigalgs, sha256)? };
    let qtp = if hello.quic { quic.and_then(|p| qtp(p, sha256)) } else { None };
    Some(Fingerprint { ja4, ja4n, qtp })
}

/// Part a, but for the number of extensions.
struct First {
    quic: bool,
    version: [u8; 2],
    sni: bool,
    ciphers: usize,
    alpn: [u8; 2],
}

/// `types`: the extensions to count, sorted.
fn ja4(first: &First, b: &[u8; 12], types: &[u16], sigalgs: &[u16], sha256: Sha256) -> Option<[u8; JA4_LEN]> {
    let hashed: Vec<u16> = types.iter().copied().filter(|&t| t != SERVER_NAME && t != ALPN).collect();
    let c = if hashed.is_empty() {
        NO_HASH
    } else {
        let mut raw = hex_list(&hashed);
        if !sigalgs.is_empty() {
            raw.push(b'_');
            raw.extend(hex_list(sigalgs)); // in the client's order
        }
        hash12(&raw, sha256)?
    };
    let mut out = [b'_'; JA4_LEN];
    out[0] = if first.quic { b'q' } else { b't' };
    out[1..3].copy_from_slice(&first.version);
    out[3] = if first.sni { b'd' } else { b'i' };
    out[4..6].copy_from_slice(&count(first.ciphers));
    out[6..8].copy_from_slice(&count(types.len()));
    out[8..10].copy_from_slice(&first.alpn);
    out[11..23].copy_from_slice(b);
    out[24..36].copy_from_slice(&c);
    Some(out)
}

/// The highest version of supported_versions, else the hello's own field.
fn version(list: Option<&[u8]>, legacy: u16) -> [u8; 2] {
    let offered = u16s(list.and_then(|l| l.get(1..)).unwrap_or_default());
    let best = offered.filter(|&v| !is_grease(v)).max().filter(|&v| v > 0);
    match best.unwrap_or(legacy) {
        0x0304 => *b"13",
        0x0303 => *b"12",
        0x0302 => *b"11",
        0x0301 => *b"10",
        0x0300 => *b"s3",
        0x0002 => *b"s2",
        _ => *b"00",
    }
}

/// The first and last character of the first protocol offered; when either is
/// not alphanumeric, the first and last digit of its hex; `00` for none.
fn alpn_ends(list: Option<&[u8]>) -> [u8; 2] {
    // the list's length (2), then a length (1) and a name, each
    let name = list.and_then(|l| {
        let (&len, names) = l.get(2..)?.split_first()?;
        names.get(..usize::from(len))
    });
    let Some((&first, &last)) = name.and_then(|n| n.first().zip(n.last())) else { return *b"00" };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        [first, last]
    } else {
        [digit(first >> 4), digit(last)]
    }
}

/// The fingerprint of a quic_transport_parameters body, `NN_<ids>_<values>`;
/// `None` when it is empty or malformed.
fn qtp(body: &[u8], sha256: Sha256) -> Option<[u8; QTP_LEN]> {
    let mut params: Vec<(u64, &[u8])> = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (id, tail) = varint(rest)?;
        let (len, tail) = varint(tail)?;
        let (value, tail) = tail.split_at_checked(usize::try_from(len).ok()?)?;
        rest = tail;
        // GREASE (31 * N + 27), and google connection options, which one
        // Chrome sends on some connections and not on others
        if id % 31 != 27 && id != 0x3127 {
            params.push((id, value));
        }
    }
    params.sort_unstable_by_key(|p| p.0); // Chromium shuffles them
    if params.is_empty() || params.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    let (mut ids, mut values) = (Vec::new(), Vec::new());
    for &(id, value) in &params {
        separate(&mut ids, b',');
        hex_number(&mut ids, id);
        if !counts_by_value(id) {
            continue;
        }
        separate(&mut values, b',');
        hex_number(&mut values, id);
        values.push(b'=');
        if id == VERSION_INFORMATION {
            if value.len() % 4 != 0 {
                return None;
            }
            let mut some = false;
            for v in value.chunks_exact(4) {
                if v.iter().all(|b| b & 0x0f == 0x0a) {
                    continue; // a GREASE version
                }
                if some {
                    values.push(b'.');
                }
                some = true;
                hex(&mut values, v);
            }
        } else {
            hex(&mut values, value);
        }
    }
    let mut out = [b'_'; QTP_LEN];
    out[..2].copy_from_slice(&count(params.len()));
    out[3..15].copy_from_slice(&hash12(&ids, sha256)?);
    out[16..].copy_from_slice(&if values.is_empty() { NO_HASH } else { hash12(&values, sha256)? });
    Some(out)
}

const VERSION_INFORMATION: u64 = 0x11;

/// The parameters whose value, as sent, is part of the fingerprint: the
/// numeric ones of RFC 9000 §18.2, max_datagram_frame_size, min_ack_delay and
/// version_information. The others are of one connection, or free text.
fn counts_by_value(id: u64) -> bool {
    matches!(id, 0x01 | 0x03..=0x0c | 0x0e | VERSION_INFORMATION | 0x20 | 0xff04_de1b)
}

/// A QUIC variable-length integer (RFC 9000 §16) and what follows it.
fn varint(s: &[u8]) -> Option<(u64, &[u8])> {
    let (int, rest) = s.split_at_checked(1 << (s.first()? >> 6))?;
    let first = u64::from(int[0] & 0x3f);
    Some((int[1..].iter().fold(first, |n, &b| n << 8 | u64::from(b)), rest))
}

/// The big-endian pairs of `s`; an odd last byte is left out.
fn u16s(s: &[u8]) -> impl Iterator<Item = u16> + '_ {
    s.chunks_exact(2).map(|p| u16::from_be_bytes([p[0], p[1]]))
}

/// 0x0a0a, 0x1a1a, ... 0xfafa (RFC 8701)
fn is_grease(v: u16) -> bool {
    v >> 8 == v & 0xff && v & 0x0f == 0x0a
}

/// Two decimal digits, at most 99.
fn count(n: usize) -> [u8; 2] {
    let n = n.min(99) as u8;
    [b'0' + n / 10, b'0' + n % 10]
}

/// The low four bits as a hex digit.
fn digit(n: u8) -> u8 {
    b"0123456789abcdef"[usize::from(n & 0x0f)]
}

fn hex(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        out.extend([digit(b >> 4), digit(b)]);
    }
}

/// Without leading zeros.
fn hex_number(out: &mut Vec<u8>, n: u64) {
    out.extend(format!("{n:x}").into_bytes());
}

fn separate(list: &mut Vec<u8>, by: u8) {
    if !list.is_empty() {
        list.push(by);
    }
}

fn hex_list(list: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 * list.len());
    for v in list {
        separate(&mut out, b',');
        hex(&mut out, &v.to_be_bytes());
    }
    out
}

/// The first 12 hex digits of its SHA-256.
fn hash12(s: &[u8], sha256: Sha256) -> Option<[u8; 12]> {
    let sum = sha256(s)?;
    let mut out = NO_HASH;
    for (to, b) in out.chunks_exact_mut(2).zip(sum) {
        to.copy_from_slice(&[digit(b >> 4), digit(b)]);
    }
    Some(out)
}
