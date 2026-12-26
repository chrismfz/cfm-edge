//! What the tests and the fuzz target share: a SHA-256 (the crate has none;
//! `vectors.rs` checks this one) and the parts of a hello.
#![allow(dead_code)]

pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    // the first 32 bits of the fractional part of a root of the nth prime
    let primes = (2u64..).filter(|n| (2..*n).take_while(|d| d * d <= *n).all(|d| n % d != 0));
    let root = |p: u64, cube: bool| {
        // floor(root(p) * 2^32) by bits, exact in u128 (a cube of 36 bits)
        let (mut r, target) = (0u128, u128::from(p) << if cube { 96 } else { 64 });
        for bit in (0..38).rev() {
            let t = r | 1 << bit;
            if (if cube { t * t * t } else { t * t }) <= target {
                r = t;
            }
        }
        r as u32
    };
    let primes: Vec<u64> = primes.take(64).collect();
    let k: Vec<u32> = primes.iter().map(|&p| root(p, true)).collect();
    let mut h: Vec<u32> = primes[..8].iter().map(|&p| root(p, false)).collect();

    let mut m = data.to_vec();
    m.push(0x80);
    m.resize(m.len().next_multiple_of(64) + if m.len() % 64 > 56 || m.len() % 64 == 0 { 64 } else { 0 }, 0);
    let end = m.len() - 8;
    m[end..].copy_from_slice(&(8 * data.len() as u64).to_be_bytes());
    for block in m.chunks_exact(64) {
        let mut w: Vec<u32> = block.chunks_exact(4).map(|b| u32::from_be_bytes(b.try_into().unwrap())).collect();
        for i in 16..64 {
            let (a, b) = (w[i - 15], w[i - 2]);
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ a >> 3;
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ b >> 10;
            w.push(w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1));
        }
        let mut v = h.clone();
        for i in 0..64 {
            let (a, e) = (v[0], v[4]);
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = [s1, e & v[5] ^ !e & v[6], k[i], w[i]].iter().fold(v[7], |s, &x| s.wrapping_add(x));
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add(a & v[1] ^ a & v[2] ^ v[1] & v[2]);
            v.rotate_right(1);
            v[4] = v[4].wrapping_add(t1);
            v[0] = t1.wrapping_add(t2);
        }
        h.iter_mut().zip(v).for_each(|(h, v)| *h = h.wrapping_add(v));
    }
    let mut out = [0; 32];
    out.chunks_exact_mut(4).zip(h).for_each(|(o, h)| o.copy_from_slice(&h.to_be_bytes()));
    Some(out)
}

pub fn u16s(list: &[u16]) -> Vec<u8> {
    list.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// Extensions as a hello's block.
pub fn block(list: &[(u16, Vec<u8>)]) -> Vec<u8> {
    list.iter().flat_map(|(t, d)| [u16s(&[*t, d.len() as u16]), d.clone()].concat()).collect()
}

/// The shortest QUIC varint of `n`.
pub fn varint(n: u64) -> Vec<u8> {
    let b = n.to_be_bytes();
    match n {
        0..=0x3f => vec![b[7]],
        0x40..=0x3fff => vec![b[6] | 0x40, b[7]],
        0x4000..=0x3fff_ffff => [&[b[4] | 0x80], &b[5..]].concat(),
        _ => [&[b[0] | 0xc0], &b[1..]].concat(),
    }
}

/// A QUIC transport parameter.
pub fn param(id: u64, value: &[u8]) -> Vec<u8> {
    [varint(id), varint(value.len() as u64), value.to_vec()].concat()
}

/// The hello of CFM's scripts/tests/cfm_ja4_test.lua ("V1"): Chrome's shape,
/// GREASE included.
pub fn chrome_ciphers() -> Vec<u8> {
    u16s(&[
        0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
        0x002f, 0x0035,
    ])
}

pub fn chrome_extensions() -> Vec<(u16, Vec<u8>)> {
    let list = |v: &[u16]| [u16s(&[2 * v.len() as u16]), u16s(v)].concat();
    vec![
        (0x1a1a, vec![]),
        (0x0000, b"\0\x0e\0\0\x0bspike.local".to_vec()),
        (0x0017, vec![]),
        (0xff01, vec![0]),
        (0x000a, list(&[0x4a4a, 0x001d, 0x0017, 0x0018])),
        (0x000b, vec![1, 0]),
        (0x0023, vec![]),
        (0x0010, b"\0\x0c\x02h2\x08http/1.1".to_vec()),
        (0x0005, vec![1, 0, 0, 0, 0]),
        (0x000d, list(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
        (0x0012, vec![]),
        (0x0033, [u16s(&[36, 0x001d, 32]), vec![0x11; 32]].concat()),
        (0x002d, vec![1, 1]),
        (0x002b, [vec![6], u16s(&[0x5a5a, 0x0304, 0x0303])].concat()),
        (0x001b, vec![2, 0, 2]),
        (0xfafa, vec![0]),
    ]
}

/// Chromium's transport parameters, a GREASE one with them.
pub fn chromium_params() -> Vec<(u64, Vec<u8>)> {
    vec![
        (0x01, varint(30000)),
        (0x03, varint(1472)),
        (0x04, varint(15728640)),
        (0x05, varint(6291456)),
        (0x06, varint(6291456)),
        (0x07, varint(6291456)),
        (0x08, varint(100)),
        (0x09, varint(103)),
        (0x0f, vec![]),
        (0x11, vec![0, 0, 0, 1, 138, 154, 26, 170, 0, 0, 0, 1]),
        (0x20, varint(65536)),
        (0x3128, b"ORIG".to_vec()),
        (31 * 5 + 27, vec![1, 2]),
    ]
}

pub fn params(list: &[(u64, Vec<u8>)]) -> Vec<u8> {
    list.iter().flat_map(|(id, v)| param(*id, v)).collect()
}
