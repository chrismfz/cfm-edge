//! A ClientHello, two ways:
//!
//! - any bytes as the ciphers and the extensions: no panic, no read out of
//!   bounds, and an answer has the shape CFM's daemon accepts;
//! - a hello built from the input, well-formed: it has a fingerprint, and what
//!   the fingerprint must not see (the order of ciphers, extensions and QUIC
//!   parameters, GREASE, and for `ja4n` the resumption extensions) changes
//!   nothing.
#![no_main]
use cfm_fp::{compute, Fingerprint, Hello, MAX_HELLO};
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/common/mod.rs"]
mod common;
use common::{block, params, u16s};

/// Not SHA-256, which `vectors.rs` covers: only quick, and different for
/// different input.
fn sum(s: &[u8]) -> Option<[u8; 32]> {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in s {
        h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
    let mut out = [0; 32];
    out[..8].copy_from_slice(&h.to_le_bytes());
    Some(out)
}

fn of(ciphers: &[u8], extensions: &[u8], legacy_version: u16, quic: bool) -> Option<Fingerprint> {
    let f = compute(&Hello { ciphers, extensions, legacy_version, sslv2: false, quic }, &sum)?;
    shape(&f, quic);
    Some(f)
}

fn shape(f: &Fingerprint, quic: bool) {
    let hex = |s: &[u8]| s.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    for j in [&f.ja4, &f.ja4n] {
        assert_eq!(j[0], if quic { b'q' } else { b't' });
        assert!(j[1..3].iter().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()));
        assert!(matches!(j[3], b'd' | b'i') && j[4..8].iter().all(u8::is_ascii_digit));
        assert!(j[8..10].iter().all(u8::is_ascii_alphanumeric));
        assert!(j[10] == b'_' && hex(&j[11..23]) && j[23] == b'_' && hex(&j[24..]));
    }
    if let Some(q) = &f.qtp {
        assert!(quic && q[..2].iter().all(u8::is_ascii_digit));
        assert!(q[2] == b'_' && hex(&q[3..15]) && q[15] == b'_' && hex(&q[16..]));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&how, rest)) = data.split_first() else { return };
    let quic = how & 2 != 0;
    if how & 1 == 0 {
        // the first byte: where the ciphers end
        let Some((&n, rest)) = rest.split_first() else { return };
        let (ciphers, extensions) = rest.split_at(usize::from(n).min(rest.len()));
        let legacy = u16::from(how >> 2) | 0x0300;
        of(ciphers, extensions, legacy, quic);
        // all of it as one QUIC extension: its parser, past the header
        if let Ok(len) = u16::try_from(rest.len()) {
            let one = [&[0, 57][..], &len.to_be_bytes(), rest].concat();
            assert_eq!(of(&[0x13, 1], &one, legacy, true).is_some(), one.len() + 2 <= MAX_HELLO);
        }
    } else {
        built(rest, quic);
    }
});

/// The input as numbers; zeros once it is used up.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        self.bytes(1).first().copied().unwrap_or(0)
    }
    fn word(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n.min(self.0.len()));
        self.0 = b;
        a
    }
}

fn grease(v: u16) -> bool {
    v >> 8 == v & 0xff && v & 0x0f == 0x0a
}

fn built(data: &[u8], quic: bool) {
    let mut i = Input(data);
    let mut ciphers: Vec<u16> = (0..i.byte() % 24 + 1).map(|_| i.word()).collect();
    // one of a kind: of two, the first counts, so their order would matter
    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    for _ in 0..i.byte() % 24 {
        let kind = match i.byte() {
            n @ 0..=99 => u16::from(n % 60),
            _ => i.word(),
        };
        let n = usize::from(i.byte() % 32);
        let value = i.bytes(n).to_vec();
        if kind != 57 && exts.iter().all(|e| e.0 != kind) {
            exts.push((kind, value));
        }
    }
    let mut quics: Vec<(u64, Vec<u8>)> = Vec::new();
    for _ in 0..i.byte() % 24 {
        let id = match i.byte() {
            n @ 0..=199 => u64::from(n % 0x22),
            n => u64::from(i.word()) << (n % 46),
        };
        let mut n = usize::from(i.byte() % 24);
        if id == 0x11 {
            n &= !3;
        }
        let mut value = i.bytes(n).to_vec();
        value.resize(n, 0);
        if quics.iter().all(|q| q.0 != id) {
            quics.push((id, value));
        }
    }
    let with_quic = |e: &[(u16, Vec<u8>)], q: &[(u64, Vec<u8>)]| {
        let mut e = e.to_vec();
        e.push((57, params(q)));
        block(&e)
    };
    let legacy = i.word();
    let f = of(&u16s(&ciphers), &with_quic(&exts, &quics), legacy, quic).expect("a well-formed hello");
    assert_eq!(f.qtp.is_some(), quic && quics.iter().any(|q| q.0 % 31 != 27 && q.0 != 0x3127));
    let count = ciphers.iter().filter(|&&c| !grease(c)).count();
    assert_eq!(&f.ja4[4..6], format!("{count:02}").as_bytes());

    ciphers.reverse();
    ciphers.push(0x5a5a);
    exts.reverse();
    if exts.iter().all(|e| e.0 != 0x0a0a) {
        exts.push((0x0a0a, vec![1, 2, 3]));
    }
    quics.reverse();
    quics.push((31 * u64::from(i.word()) + 27 + (31 << 40), vec![9]));
    let again = of(&u16s(&ciphers), &with_quic(&exts, &quics), legacy, quic);
    assert_eq!(again, Some(f));

    exts.retain(|e| e.0 != 41 && e.0 != 42);
    let fresh = of(&u16s(&ciphers), &with_quic(&exts, &quics), legacy, quic).unwrap();
    assert_eq!((fresh.ja4, fresh.ja4n), (f.ja4n, f.ja4n));
}
