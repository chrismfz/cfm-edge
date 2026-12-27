//! The clearance token, two ways:
//!
//! - any bytes as the token, its host or its JSON: no panic, and never `Ok`, for its hmac was
//!   not made with the secret (the hash here keeps what it is given apart, no more);
//! - a token made for any client and host is taken for them, and for no other.
#![no_main]
use cfm_clear::{check, mint, normalize_host, Bound, Verdict};
use libfuzzer_sys::fuzz_target;

/// Not SHA-256, which `tokens.rs` covers: only quick, and different for different input.
fn sum(s: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (i, o) in out.chunks_mut(8).enumerate() {
        let h = s.iter().fold(0xcbf2_9ce4_8422_2325u64 ^ i as u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
        o.copy_from_slice(&h.to_le_bytes());
    }
    out
}

const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(s: &[u8]) -> Vec<u8> {
    let bits: Vec<u8> = s.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)).collect();
    bits.chunks(6).map(|c| A[(c.iter().fold(0, |n, b| n << 1 | b) << (6 - c.len())) as usize]).collect()
}

fuzz_target!(|d: &[u8]| {
    let web = Bound { ip: b"203.0.113.7", host: b"www.example.test", scope: b"web", secret: b"a secret of the node" };
    assert_ne!(check(d, &web, 9, &sum), Verdict::Ok);
    assert_ne!(check(&b64(d), &web, 9, &sum), Verdict::Ok);

    let (ip, host) = d.split_at(d.len() / 2);
    let b = Bound { ip, host, ..web };
    let Some(t) = mint(&b, 10, b"nonce", &sum) else {
        return;
    };
    // a host that changes when it is normalized again ("a...", which nginx refuses) is bound to
    // neither form, as on the Lua's side. A `|` in either: mint made none
    let norm = normalize_host(host);
    if normalize_host(&norm) != norm {
        return;
    }
    assert_eq!(check(&t, &b, 9, &sum), Verdict::Ok);
    assert_eq!(check(&t, &b, 10, &sum), Verdict::Expired);
    let mut other = ip.to_vec();
    other.push(b'1');
    assert_eq!(check(&t, &Bound { ip: &other, ..b }, 9, &sum), Verdict::IpMismatch);
    let far = [b"x", &norm[..]].concat();
    if normalize_host(&far) != norm {
        assert_eq!(check(&t, &Bound { host: &far, ..b }, 9, &sum), Verdict::HostMismatch);
    }
});
