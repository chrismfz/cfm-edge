//! A number for a client, in memory that a node's workers share: when it was last forgiven, until when the daemon has heard of it (`cfm_waf_push_v1`).
//!
//! An entry is one word, a part of the client's hash and the number, changed by compare-and-swap. A place without room gives up its lowest number: who was forgiven
//! longest ago, whose time ends first.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::sha256;

const WAYS: usize = 8;

pub struct Marks<'a> {
    pub secret: [u64; 2],
    /// a whole number of places of 8, all 0 at first
    pub entries: &'a [AtomicU64],
}

/// Who is meant by an address, however it is written: an IPv6 client is its /64, which an unblock frees whole.
pub fn client(ip: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(ip).ok().and_then(|s| s.parse::<IpAddr>().ok()).map(|a| a.to_canonical()) {
        Some(IpAddr::V4(a)) => a.octets().to_vec(),
        Some(IpAddr::V6(a)) => a.octets()[..8].to_vec(),
        None => ip.to_vec(),
    }
}

impl Marks<'_> {
    fn place(&self, who: &[u8]) -> Option<(&[AtomicU64], u64)> {
        let key = [&self.secret[0].to_le_bytes()[..], &self.secret[1].to_le_bytes(), who].concat();
        let hash = u64::from_le_bytes(sha256::digest(&key)[..8].try_into().ok()?);
        let first = (hash & 0xffff_ffff).checked_rem((self.entries.len() / WAYS) as u64)? as usize * WAYS;
        Some((&self.entries[first..first + WAYS], hash >> 32))
    }

    /// Its number; 0: it has none.
    pub fn get(&self, who: &[u8]) -> u32 {
        let Some((place, tag)) = self.place(who) else { return 0 };
        let all = place.iter().map(|e| e.load(Ordering::Acquire));
        all.filter(|e| e >> 32 == tag).map(|e| e as u32).max().unwrap_or(0)
    }

    /// Gives it what `new` makes of its number, and says what that was.
    pub fn change(&self, who: &[u8], new: impl Fn(u32) -> u32) -> u32 {
        let Some((place, tag)) = self.place(who) else { return 0 };
        for _ in 0..64 {
            let all = || place.iter().map(|e| (e, e.load(Ordering::Acquire)));
            let same = all().find(|(_, e)| *e as u32 != 0 && e >> 32 == tag);
            let old = same.map_or(0, |(_, e)| e as u32);
            let to = new(old);
            if to == old {
                return old;
            }
            let Some((at, was)) = same.or_else(|| all().min_by_key(|(_, e)| *e as u32)) else { return 0 };
            if at.compare_exchange(was, tag << 32 | u64::from(to), Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return old;
            }
        }
        0
    }

    /// How many have a number above this one.
    pub fn above(&self, n: u32) -> usize {
        self.entries.iter().filter(|e| e.load(Ordering::Relaxed) as u32 > n).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(n: usize) -> Vec<AtomicU64> {
        (0..n).map(|_| AtomicU64::new(0)).collect()
    }

    #[test]
    fn a_number_each() {
        let e = entries(64);
        let m = Marks { secret: [1, 2], entries: &e };
        assert_eq!((m.get(b"a"), m.change(b"a", |_| 0), m.above(0)), (0, 0, 0));
        assert_eq!((m.change(b"a", |_| 5), m.get(b"a"), m.get(b"b")), (0, 5, 0));
        assert_eq!((m.change(b"a", |n| n.max(3)), m.change(b"b", |_| 7), m.above(4), m.above(5)), (5, 0, 2, 1));
        assert_eq!((m.change(b"a", |_| 0), m.get(b"a"), m.get(b"b"), m.above(0)), (5, 0, 7, 1));
        // an entry of its own that was given back is not two
        assert_eq!((m.change(b"a", |_| 9), m.change(b"a", |_| 10), m.get(b"a"), m.above(0)), (0, 9, 10, 2));
        let none = Marks { secret: [1, 2], entries: &[] };
        assert_eq!((none.change(b"a", |_| 1), none.get(b"a")), (0, 0));
    }

    #[test]
    fn the_lowest_goes() {
        let e = entries(WAYS);
        let m = Marks { secret: [1, 2], entries: &e };
        for i in 1..=20u32 {
            m.change(&i.to_le_bytes(), |_| i);
        }
        assert!((1..=12u32).all(|i| m.get(&i.to_le_bytes()) == 0) && (13..=20u32).all(|i| m.get(&i.to_le_bytes()) == i));
    }

    #[test]
    fn however_it_is_written() {
        assert_eq!(client(b"203.0.113.9"), client(b"::ffff:203.0.113.9"));
        assert_eq!(client(b"2001:db8::1"), client(b"2001:0DB8:0:0:ffff::2"));
        assert_ne!(client(b"2001:db8::1"), client(b"2001:db8:0:1::1"));
        assert_ne!(client(b"203.0.113.9"), client(b"203.0.113.8"));
        assert_eq!(client(b"unix:"), b"unix:");
    }
}
