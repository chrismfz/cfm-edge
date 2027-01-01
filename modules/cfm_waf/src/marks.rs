//! A number for a client, in memory that a node's workers share: when it was last forgiven, until when the daemon has heard of it (`cfm_waf_push_v1`).
//!
//! An entry is one word, a part of the client's hash and the number, changed by compare-and-swap. A place without room gives up its lowest number: who was forgiven
//! longest ago, whose time ends first.
//!
//! [`Marks::forgive`] and [`Marks::since`] lose nothing by that: the first word of a place is its floor, the highest number that it gave up, and a client's number is never
//! below it. So a client whose own was given up has another number than before, never an old one: it is told of once more, and is never silent for a window from before.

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

    /// The number that a client was forgiven with, or its place's floor; 0: nobody there ever was. It only grows.
    pub fn since(&self, who: &[u8]) -> u32 {
        let Some((place, tag)) = self.place(who) else { return 0 };
        let own = place[1..].iter().map(|e| e.load(Ordering::Acquire)).filter(|e| e >> 32 == tag).map(|e| e as u32).max();
        // (read after the entries: what one was given up for is there before it goes)
        own.unwrap_or(0).max(place[0].load(Ordering::Acquire) as u32)
    }

    /// Forgives a client: its number is `next`'s from now on, which gives another and higher one each time. A list of its own, not one of [`Self::change`]'s.
    pub fn forgive(&self, who: &[u8], next: impl Fn() -> u32) {
        let Some((place, tag)) = self.place(who) else { return };
        loop {
            let to = next();
            // it has to be above all that the client ever had
            if to <= self.since(who) {
                continue;
            }
            let all = || place[1..].iter().map(|e| (e, e.load(Ordering::Acquire)));
            let same = all().find(|(_, e)| *e as u32 != 0 && e >> 32 == tag);
            let Some((at, was)) = same.or_else(|| all().min_by_key(|(_, e)| *e as u32)) else { return };
            if same.is_none() {
                place[0].fetch_max(was & 0xffff_ffff, Ordering::AcqRel);
            }
            if at.compare_exchange(was, tag << 32 | u64::from(to), Ordering::AcqRel, Ordering::Acquire).is_ok() && self.since(who) == to {
                return;
            }
        }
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

    /// An operator unblocks many at once: none of them keeps a window from before, nor gets one back.
    #[test]
    fn many_are_forgiven() {
        use std::cell::Cell;
        use std::collections::HashSet;
        let e = entries(8192);
        let m = Marks { secret: [1, 2], entries: &e };
        let seq = Cell::new(0);
        let next = || {
            seq.set(seq.get() + 1);
            seq.get()
        };
        let who = |i: u32| i.to_le_bytes();
        // what each was ever told under
        let mut had: Vec<HashSet<u32>> = (0..20_000).map(|i| HashSet::from([m.since(&who(i))])).collect();
        for _ in 0..2 {
            for i in 0..20_000 {
                m.forgive(&who(i), next);
            }
            let silent = (0..20_000).filter(|i| had[*i as usize].contains(&m.since(&who(*i)))).count();
            assert_eq!(silent, 0);
            for i in 0..20_000 {
                had[i as usize].insert(m.since(&who(i)));
            }
        }
        // one that was never forgiven is no worse off for its neighbours: a number of its own place, which only grows
        let was = m.since(b"x");
        (0..5_000).for_each(|i| m.forgive(&who(i), next));
        assert!(m.since(b"x") >= was);
        let none = Marks { secret: [1, 2], entries: &[] };
        none.forgive(b"a", next);
        assert_eq!(none.since(b"a"), 0);
    }

    #[test]
    fn many_at_once() {
        use std::sync::atomic::AtomicU32;
        let e = entries(2 * WAYS);
        let seq = AtomicU32::new(0);
        std::thread::scope(|s| {
            for t in 0..4u32 {
                let (e, seq) = (&e, &seq);
                s.spawn(move || {
                    let m = Marks { secret: [1, 2], entries: e };
                    for i in 0..20_000u32 {
                        // (of each thread some of its own)
                        let who = [t.to_le_bytes(), (i % 9).to_le_bytes()].concat();
                        let was = m.since(&who);
                        m.forgive(&who, || seq.fetch_add(1, Ordering::Relaxed) + 1);
                        assert!(m.since(&who) > was);
                    }
                });
            }
        });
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
