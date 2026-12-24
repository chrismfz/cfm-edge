//! The country and ASN table, two ways:
//!
//! - any bytes, as shared memory could hold them after a corruption: opening,
//!   checking and looking up never panic nor read out of bounds (ASan), and
//!   the check says the same whatever its steps are;
//! - a table built from the input: the check passes it, and every lookup says
//!   what a plain walk over the ranges says.
#![no_main]
use cfm_geo::{Answer, Check, Field, View, HEADER, MAGIC};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&how, rest)) = data.split_first() else { return };
    if how & 1 == 0 {
        any(rest, how & 2 == 0);
    } else {
        built(rest);
    }
});

fn check(b: &[u8], budget: usize) -> Result<(), String> {
    let mut c = Check::header(b, b.len() as u64)?;
    while !c.step(b, budget)? {}
    Ok(())
}

fn any(data: &[u8], fix: bool) {
    let mut b = data.to_vec();
    if fix {
        // past the first rules at once: the magic, the header's length, small
        // counts and a length that fits them
        if b.len() < HEADER {
            b.resize(HEADER, 0);
        }
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&(HEADER as u32).to_le_bytes());
        for at in [25, 26, 27, 29, 30, 31, 33, 34, 35, 37, 38, 39] {
            b[at] = 0;
        }
        let n = |at: usize| usize::from(b[at]);
        let end = HEADER + 12 * n(24) + 8 * n(28) + 8 * n(32);
        b[16..24].copy_from_slice(&(end as u64).to_le_bytes());
        b.resize(end, 0);
    }
    let whole = check(&b, usize::MAX);
    assert_eq!(whole, check(&b, 1));
    let v = View::open(&b);
    if whole.is_ok() {
        assert!(v.is_some());
    }
    if let Some(v) = v {
        let _ = (v.counts(), v.country().name(), v.asn().name());
        for w in data.windows(16).step_by(7).take(64) {
            let a: [u8; 16] = w.try_into().unwrap();
            let four = v.lookup4(u32::from_be_bytes([a[0], a[1], a[2], a[3]]));
            let six = v.lookup6(&a);
            // a checked table answers every address
            assert!(whole.is_err() || four.is_some() && six.is_some());
        }
        for a in [[0; 16], [0xff; 16]] {
            let _ = v.lookup6(&a);
        }
    }
}

/// The input as numbers; zeros once it is used up.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        let n = N.min(self.0.len());
        out[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        out
    }
    fn byte(&mut self) -> u8 {
        self.take::<1>()[0]
    }
}

type Pair = ([u8; 2], u32);

fn built(data: &[u8]) {
    let mut i = Input(data);
    let there = i.byte() % 3 + 1; // country, ASN or both
    let pairs: Vec<Pair> = (0..i.byte() % 8 + 1)
        .map(|_| {
            let [a, b, c] = i.take();
            let cc = if there & 1 != 0 && a & 1 != 0 { [b'A' + b % 26, b'A' + c % 26] } else { [0; 2] };
            (cc, if there & 2 != 0 { u32::from_le_bytes(i.take()) } else { 0 })
        })
        .collect();
    let mut six = vec![(0u64, 0usize)];
    for _ in 0..i.byte() % 32 {
        six.push((u64::from_be_bytes(i.take()), usize::from(i.byte()) % pairs.len()));
    }
    let mut four = vec![(0u32, 0usize)];
    for _ in 0..i.byte() % 32 {
        four.push((u32::from_be_bytes(i.take()), usize::from(i.byte()) % pairs.len()));
    }
    six.sort();
    six.dedup_by_key(|r| r.0);
    four.sort();
    four.dedup_by_key(|r| r.0);
    let mut prefixes: Vec<(u128, u8, u8)> = (0..i.byte() % 9)
        .map(|_| {
            let bits = i.byte() % 96 + 1;
            let net = u128::from_be_bytes(i.take()) >> (128 - bits) << (128 - bits);
            let fields = i.byte() & there;
            (net, bits, if fields == 0 { there } else { fields })
        })
        .collect();
    prefixes.sort();
    prefixes.dedup_by_key(|p| (p.0, p.1));

    let mut b = vec![0u8; HEADER];
    b[..8].copy_from_slice(MAGIC);
    b[8..12].copy_from_slice(&(HEADER as u32).to_le_bytes());
    for (at, n) in [(24, six.len()), (28, four.len()), (32, pairs.len()), (36, prefixes.len())] {
        b[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
    }
    b[72] = there & 1;
    b[152] = there & 2; // IPLocate
    for (n, p) in prefixes.iter().enumerate() {
        let h = &mut b[232 + 24 * n..][..24];
        h[..16].copy_from_slice(&p.0.to_be_bytes());
        (h[16], h[17]) = (p.1, p.2);
    }
    six.iter().for_each(|r| b.extend(r.0.to_le_bytes()));
    four.iter().for_each(|r| b.extend(r.0.to_le_bytes()));
    six.iter().for_each(|r| b.extend((r.1 as u32).to_le_bytes()));
    four.iter().for_each(|r| b.extend((r.1 as u32).to_le_bytes()));
    for (cc, asn) in &pairs {
        b.extend([cc[0], cc[1], 0, 0]);
        b.extend(asn.to_le_bytes());
    }
    let end = b.len() as u64;
    b[16..24].copy_from_slice(&end.to_le_bytes());

    assert_eq!(check(&b, 1 + usize::from(i.byte())), Ok(()));
    let v = View::open(&b).unwrap();

    let walk4 = |a: u32| pairs[four.iter().rev().find(|r| r.0 <= a).unwrap().1];
    let walk6 = |ip: [u8; 16]| -> Pair {
        if ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
            return walk4(u32::from_be_bytes([ip[12], ip[13], ip[14], ip[15]]));
        }
        let hi = u64::from_be_bytes(ip[..8].try_into().unwrap());
        let mut p = pairs[six.iter().rev().find(|r| r.0 <= hi).unwrap().1];
        let bit = |a: &[u8; 16], n: usize| a[n / 8] >> (7 - n % 8) & 1;
        for (net, bits, fields) in &prefixes {
            let (net, bits) = (net.to_be_bytes(), usize::from(*bits));
            if (0..bits).all(|n| bit(&net, n) == bit(&ip, n)) {
                // the 32 bits after the prefix are the IPv4 address
                let q = walk4((bits..bits + 32).fold(0, |a, n| a << 1 | u32::from(bit(&ip, n))));
                if fields & 1 != 0 {
                    p.0 = q.0;
                }
                if fields & 2 != 0 {
                    p.1 = q.1;
                }
            }
        }
        p
    };
    let answer = |p: Pair| Answer {
        country: match p.0 {
            _ if there & 1 == 0 => Field::NotReported,
            [0, 0] => Field::NoRecord,
            cc => Field::Value(cc),
        },
        asn: match p.1 {
            _ if there & 2 == 0 => Field::NotReported,
            0 => Field::NoRecord,
            n => Field::Value(n),
        },
    };
    // every edge of every range, and addresses of the input's own
    for r in &four {
        for a in [r.0.wrapping_sub(1), r.0, r.0.wrapping_add(1)] {
            assert_eq!(v.lookup4(a), Some(answer(walk4(a))));
            let mut m = [0; 16];
            m[10..12].fill(0xff);
            m[12..].copy_from_slice(&a.to_be_bytes());
            assert_eq!(v.lookup6(&m), Some(answer(walk4(a))));
        }
    }
    let mut ask: Vec<[u8; 16]> = vec![[0; 16], [0xff; 16], i.take(), i.take()];
    for r in &six {
        for a in [r.0.wrapping_sub(1), r.0, r.0.wrapping_add(1)] {
            ask.push((u128::from(a) << 64 | u128::from(i.byte())).to_be_bytes());
        }
    }
    for p in &prefixes {
        for r in &four {
            ask.push((p.0 | u128::from(r.0) << (96 - p.1)).to_be_bytes());
        }
        ask.push(p.0.wrapping_sub(1).to_be_bytes());
    }
    for a in ask {
        assert_eq!(v.lookup6(&a), Some(answer(walk6(a))), "{a:x?}");
    }
}
