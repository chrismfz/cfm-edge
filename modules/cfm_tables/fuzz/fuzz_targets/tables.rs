//! The edge tables, two ways:
//!
//! - any bytes as the file (its magic, length and checksum put right): refused, or answered
//!   from without a panic;
//! - a list of bans made of the input: each of its addresses is found, and one next to it is
//!   only where it is listed too.
#![no_main]
use cfm_tables::{address, keys, Answer, Tables, HEADER};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;

fn sum(_: &[u8]) -> Option<[u8; 32]> {
    Some([7; 32])
}

fn seal(b: &mut [u8]) {
    let n = b.len() as u64;
    b[..8].copy_from_slice(b"CFMTAB01");
    b[8..12].copy_from_slice(&(HEADER as u32).to_le_bytes());
    b[16..24].copy_from_slice(&n.to_le_bytes());
    b[40..72].fill(7);
}

fuzz_target!(|d: &[u8]| {
    address(d);
    let ua = keys::user_agent(d);
    assert!(!ua.is_empty() && ua == ua.to_ascii_lowercase() && ua.len() <= d.len().max(1));
    keys::fingerprint(d, sum);
    if let Some(rest) = d.strip_prefix(b"~") {
        keys::fingerprint(&[b"1|TLSv1.3|", rest].concat(), sum);
        keys::user_agent(&[b"Mozilla/5.0 (", rest].concat());
    }
    if d.len() >= HEADER {
        let mut b = d.to_vec();
        seal(&mut b);
        if let Ok(t) = Tables::open(b, sum) {
            t.counts();
            let ask: Vec<IpAddr> = d[HEADER..].chunks_exact(4).take(64).flat_map(|c| {
                let n = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                [Ipv4Addr::from(n).into(), Ipv6Addr::from(u128::from(n) << 96 | 1).into()]
            }).collect();
            for ip in ask {
                for now in [0, i64::from(d[0]), i64::MAX, i64::MIN] {
                    t.banned(ip, now);
                    t.revoked(ip, now);
                    t.denied(ip, Some([d[1], d[2]]), Some(u32::from(d[3])), now);
                    t.denied(ip, None, None, now);
                }
            }
            for h in d[HEADER..].split(|&c| c == 0) {
                t.locked_down(h, 0);
                t.ua_rule(h, 0);
                t.policy(h.len() as u32, 0);
            }
        }
    }

    let v4: BTreeSet<u32> = d.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    let v6: BTreeSet<u64> = d.chunks_exact(8).map(|c| 0x2002 << 48 | u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], 0, 0])).collect();
    let mut b = vec![0; HEADER];
    (b[72], b[73]) = (1, 2);
    b[88..92].copy_from_slice(&(v4.len() as u32).to_le_bytes());
    b[92..96].copy_from_slice(&(v6.len() as u32).to_le_bytes());
    for a in &v4 {
        b.extend(a.to_le_bytes());
        b.extend([0; 4]);
    }
    for a in &v6 {
        b.extend((u128::from(*a) << 64).to_be_bytes());
        b.extend([0, 0, 0, 0, 64, 0, 0, 0]);
    }
    seal(&mut b);
    let t = Tables::open(b, sum).expect("a good file");
    let yes = |ip: IpAddr| matches!(t.banned(ip, 1), Answer::Yes { .. });
    for a in &v4 {
        assert!(yes(Ipv4Addr::from(*a).into()));
        let next = a.wrapping_add(1);
        assert_eq!(yes(Ipv4Addr::from(next).into()), v4.contains(&next));
    }
    for a in &v6 {
        assert!(yes(Ipv6Addr::from(u128::from(*a) << 64 | 5).into()));
        let next = a ^ 1;
        assert_eq!(yes(Ipv6Addr::from(u128::from(next) << 64 | 5).into()), v6.contains(&next));
    }
});
