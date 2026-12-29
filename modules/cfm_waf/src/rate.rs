//! Counts of what a client does in a window (NATIVE-WAF-REQUEST.md section 4), in memory
//! that a node's workers share. A rule says that a request counts, and for what kind; its
//! caller has it counted here.
//!
//! An entry is one word (a part of the key's hash, the end of its window, the count),
//! changed by compare-and-swap: no lock, and nothing half written when a worker dies. The
//! first of a window opens it, and it does not move. A bucket without room gives up an entry
//! whose window is over, else the one with the lowest count: a flood of new keys pushes out
//! its own, not the one about to reach its threshold.
//!
//! A count may be too low by one: workers read the clock once in a turn of their loop, so
//! when two of them get a client's first requests at once, and a window of the bucket ends
//! just between their clocks, each may open an entry, and only one of the two goes on.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::sha256;

/// The longest window. (A day: `END` must hold twice that and more.)
pub const WINDOW: u64 = 86_400_000;
/// The entries of a bucket.
const WAYS: usize = 8;

/// The time in an entry, in 64 ms: of a clock that begins anew every 49 days, of which
/// an entry's end is at most [`WINDOW`] away.
const TICK: u32 = 6;
const COUNT: u32 = 12;
const END: u32 = 26;
/// The rest tells the keys of a bucket apart: one new key in eight million is taken for
/// another.
const KEY: u32 = 64 - COUNT - END;
/// How far apart two workers' clocks may be, in ticks: 10 s, for one that was held up.
const APART: u64 = 160;

const fn low(bits: u32) -> u64 {
    (1 << bits) - 1
}

/// The most it counts to.
pub const MOST: u32 = low(COUNT) as u32;

/// The entries, a whole number of buckets, all of them 0 at first; a secret, so that nobody
/// can choose keys that share a bucket; how many entries were given up with their window
/// still open.
pub struct Rates<'a> {
    pub secret: [u64; 2],
    pub entries: &'a [AtomicU64],
    pub lost: &'a AtomicU64,
}

#[derive(Clone, Copy)]
struct Entry(u64);

impl Entry {
    fn new(key: u64, end: u64, count: u64) -> Entry {
        Entry(key << (END + COUNT) | end << COUNT | count)
    }

    fn key(self) -> u64 {
        self.0 >> (END + COUNT)
    }

    fn count(self) -> u64 {
        self.0 & low(COUNT)
    }

    /// The ticks until its window, of `window` ticks at most, is over; 0: it is, or it never
    /// was.
    fn left(self, now: u64, window: u64) -> u64 {
        let left = (self.0 >> COUNT & low(END)).wrapping_sub(now) & low(END);
        if self.count() == 0 || left > window + APART { 0 } else { left }
    }
}

impl Rates<'_> {
    /// Counts one more of `client` for this rule and kind, and says how many there were in the
    /// window, this one included. `now` and `window` in ms, the first of a clock that all the
    /// workers share. None: there is no room to count in, or the others were quicker every time.
    pub fn count(&self, rule: u32, kind: &[u8], client: &[u8], now: u64, window: u64) -> Option<u32> {
        self.count_left(rule, kind, client, now, window).map(|(n, _)| n)
    }

    /// One more of `who` for `what`, of which `limit` may come in `window` ms: None, it was not counted;
    /// Some(0), it may; else the whole seconds until its window is over.
    pub fn throttle(&self, what: &[u8], who: &[u8], limit: u32, now: u64, window: u64) -> Option<u32> {
        // more than an entry can count: the same rate over a shorter window; and as many as belong to the whole
        // ticks that a window is
        let window = window.clamp(1, WINDOW);
        let parts = u64::from(limit.div_ceil(MOST - 500).max(1));
        let part = (window / parts).max(1).div_ceil(1 << TICK) << TICK;
        let (n, left) = self.count_left(0, what, who, now, part)?;
        let most = u64::from(limit) * part / window;
        Some(if u64::from(n) > most { left.div_ceil(1000).clamp(1, window.div_ceil(1000)) as u32 } else { 0 })
    }

    /// [`Self::count`], and the ms until the window is over.
    fn count_left(&self, rule: u32, kind: &[u8], client: &[u8], now: u64, window: u64) -> Option<(u32, u64)> {
        let mut key = Vec::with_capacity(32 + kind.len() + client.len());
        self.secret.iter().for_each(|s| key.extend(s.to_le_bytes()));
        key.extend(rule.to_le_bytes());
        key.extend((kind.len() as u64).to_le_bytes());
        key.extend(kind);
        key.extend(client);
        let hash = u64::from_le_bytes(sha256::digest(&key)[..8].try_into().ok()?);
        let buckets = self.entries.len() / WAYS;
        let first = (hash & low(64 - KEY)).checked_rem(buckets as u64)? as usize * WAYS;
        self.count_in(&self.entries[first..first + WAYS], hash >> (64 - KEY), now, window)
    }

    fn count_in(&self, bucket: &[AtomicU64], key: u64, now: u64, window: u64) -> Option<(u32, u64)> {
        let now = now >> TICK & low(END);
        let window = (window.clamp(1, WINDOW) + low(TICK)) >> TICK;
        for _ in 0..64 {
            let all = bucket.iter().map(|e| (e, Entry(e.load(Ordering::Acquire))));
            let mut worst: Option<(&AtomicU64, Entry, (u64, u64))> = None;
            let mut same = None;
            for (at, e) in all {
                // An entry nobody wrote over is open again when the clock has gone round: of this
                // key the window says that it is not, of others it is one that goes early.
                let left = e.left(now, if e.key() == key { window } else { WINDOW >> TICK });
                if left > 0 && e.key() == key {
                    same = Some((at, e));
                    break;
                }
                let worth = if left > 0 { (e.count(), left) } else { (0, 0) };
                if worst.is_none_or(|w| worth < w.2) {
                    worst = Some((at, e, worth));
                }
            }
            let (at, old, new) = match (same, worst) {
                (Some((_, e)), _) if e.count() == low(COUNT) => return Some((MOST, e.left(now, window) << TICK)),
                (Some((at, e)), _) => (at, e, Entry(e.0 + 1)),
                (None, Some((at, e, _))) => (at, e, Entry::new(key, now.wrapping_add(window) & low(END), 1)),
                (None, None) => return None,
            };
            if at.compare_exchange(old.0, new.0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                if same.is_none() && old.key() != key && old.left(now, WINDOW >> TICK) > 0 {
                    self.lost.fetch_add(1, Ordering::Relaxed);
                }
                return Some((new.count() as u32, new.left(now, window) << TICK));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Store(Vec<AtomicU64>, AtomicU64);

    impl Store {
        fn new(n: usize) -> Store {
            Store((0..n).map(|_| AtomicU64::new(0)).collect(), AtomicU64::new(0))
        }

        fn rates(&self) -> Rates<'_> {
            Rates { secret: [1, 2], entries: &self.0, lost: &self.1 }
        }

        fn count(&self, client: &str, now: u64, window: u64) -> u32 {
            self.rates().count(501, b"AUTH_WP_LOGIN", client.as_bytes(), now, window).unwrap()
        }

        fn lost(&self) -> u64 {
            self.1.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn a_window_opens_and_does_not_move() {
        let s = Store::new(65_536);
        let at = |now: u64| s.count("192.0.2.1", 1_000_000 + now, 20_000);
        assert_eq!([at(0), at(5_000), at(19_900), at(20_100), at(39_900)], [1, 2, 3, 1, 2]);
        assert_eq!(s.count("192.0.2.2", 1_005_000, 20_000), 1);
        assert_eq!(s.lost(), 0);
    }

    #[test]
    fn a_throttle() {
        let s = Store::new(65_536);
        let ask = |what: &str, who: &str, limit, now, window| s.rates().throttle(what.as_bytes(), who.as_bytes(), limit, now, window).unwrap();
        // 5 in 10 s
        for i in 0..5 {
            assert_eq!(ask("t|a.test", "192.0.2.1", 5, i * 100, 10_000), 0);
        }
        assert_eq!([ask("t|a.test", "192.0.2.1", 5, 600, 10_000), ask("t|a.test", "192.0.2.1", 5, 9_900, 10_000)], [10, 1]);
        assert_eq!([ask("t|b.test", "192.0.2.1", 5, 9_900, 10_000), ask("t|a.test", "192.0.2.2", 5, 9_900, 10_000)], [0, 0]);
        assert_eq!(ask("t|a.test", "192.0.2.1", 5, 10_100, 10_000), 0);
        // more than a tick can tell: as many as it counts, never none
        assert_eq!(ask("huge", "", u32::MAX, 0, 1), 0);
        // no budget at all, and more than an entry counts to: 100,000 in 10 s
        assert_eq!(ask("n", "", 0, 0, 10_000), 10);
        for limit in [4_094, 4_095, 5_000, 100_000] {
            let what = limit.to_string();
            let passed = (0..200_000u64).filter(|i| ask(&what, "", limit, 1_000_000 + i / 20, 10_000) == 0).count() as f64;
            assert!((0.97..1.04).contains(&(passed / f64::from(limit))), "{limit}: {passed}");
        }
    }

    #[test]
    fn each_rule_and_kind_apart() {
        let s = Store::new(65_536);
        let one = |rule, kind: &str, client: &str| s.rates().count(rule, kind.as_bytes(), client.as_bytes(), 0, 1000);
        for (rule, kind, client) in [(501, "A", "Bc"), (501, "AB", "c"), (512, "A", "Bc"), (501, "", "ABc")] {
            assert_eq!([one(rule, kind, client), one(rule, kind, client)], [Some(1), Some(2)]);
        }
    }

    /// The clock in an entry begins anew: a window across that, and old entries next to it.
    #[test]
    fn the_clock_turns() {
        let turn = 1u64 << (END + TICK);
        for start in [turn - 30_000, turn - 10_000, turn - 1, turn, 3 * turn - 5, 0] {
            let s = Store::new(WAYS);
            assert_eq!(s.count("a", start, 20_000), 1);
            assert_eq!(s.count("a", start + 19_000, 20_000), 2, "{start}");
            assert_eq!(s.count("a", start + 20_100, 20_000), 1, "{start}");
            assert_eq!(s.count("a", start + 20_100 + turn / 2, 20_000), 1, "{start}");
        }
        // the longest window, and one asked for that is longer
        for window in [WINDOW, 40 * WINDOW] {
            let s = Store::new(WAYS);
            assert_eq!([s.count("a", 7, window), s.count("a", 7 + WINDOW - 100, window), s.count("a", 100 + WINDOW, window)], [1, 2, 1]);
        }
        // an old count is not found open again once the clock has gone round
        let s = Store::new(WAYS);
        (1..=7).for_each(|n| assert_eq!(s.count("a", 0, 20_000), n));
        for h in 0..26 {
            assert_eq!(s.count("a", turn - WINDOW - 3_600_000 + h * 3_600_000, 20_000), 1, "{h}");
        }
        // a worker whose clock is a moment behind
        let s = Store::new(WAYS);
        assert_eq!([s.count("a", 5_000, 1_000), s.count("a", 4_900, 1_000), s.count("a", 5_990, 1_000)], [1, 2, 3]);
        let s = Store::new(WAYS);
        assert_eq!([s.count("a", 5_000, WINDOW), s.count("a", 4_000, WINDOW)], [1, 2]);
    }

    #[test]
    fn it_counts_no_further_than_it_can() {
        let s = Store::new(WAYS);
        let last = (0..MOST + 5).map(|_| s.count("a", 0, 1000)).last();
        assert_eq!(last, Some(MOST));
        assert_eq!(s.count("a", 1100, 1000), 1);
    }

    /// Many new clients in the store of a node: whoever is on the way to a threshold stays.
    #[test]
    fn a_flood_pushes_out_its_own() {
        let s = Store::new(65_536);
        let few: Vec<String> = (0..500).map(|i| format!("203.0.113.{i}")).collect();
        for n in 1..=6 {
            few.iter().for_each(|c| assert_eq!(s.count(c, n * 100, 60_000), n as u32));
        }
        for i in 0..400_000u32 {
            assert_eq!(s.count(&format!("2001:db8:{:x}:{:x}::/64", i >> 16, i & 0xffff), 1_000 + u64::from(i) / 20, 60_000), 1);
        }
        assert!(s.lost() > 300_000, "{}", s.lost());
        few.iter().for_each(|c| assert_eq!(s.count(c, 30_000, 60_000), 7));
        // once the flood is over nothing of it is in the way
        let lost = s.lost();
        (0..30_000).for_each(|i| assert_eq!(s.count(&format!("192.0.2.{i}"), 100_000, 60_000), 1));
        assert!(s.lost() - lost < 300, "{}", s.lost() - lost);
    }

    #[test]
    fn no_room_is_no_count() {
        for n in [0, 7] {
            assert_eq!(Store::new(n).rates().count(1, b"", b"", 0, 1), None);
        }
    }

    /// Nobody's is lost, whoever is quicker.
    #[test]
    fn many_at_once() {
        let s = Store::new(4 * WAYS);
        let clients: Vec<String> = (0..12).map(|i| i.to_string()).collect();
        clients.iter().for_each(|c| assert_eq!(s.count(c, 0, WINDOW), 1));
        std::thread::scope(|t| {
            for _ in 0..4 {
                t.spawn(|| (0..500).for_each(|_| clients.iter().for_each(|c| assert!(s.count(c, 10, WINDOW) > 1))));
            }
        });
        clients.iter().for_each(|c| assert_eq!(s.count(c, 20, WINDOW), 2002));
    }
}
