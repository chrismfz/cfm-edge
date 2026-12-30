//! What was said in the log a short while ago: one line a ban a minute, for all workers together.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::hash::{DefaultHasher, Hash, Hasher};

/// So many of one place are remembered.
pub const WAYS: usize = 8;

/// Is `who` to be said now (`now`: seconds), and not again for `secs`? `kept` is shared memory, all 0 at first: places of [`WAYS`]
/// words, half of `who`'s hash and the second it was said. A place whose words are all of the last `secs` has no room for another: that
/// one is not said, so there are never more lines than words. Two workers at once may both say it.
pub fn say(kept: &[[AtomicU64; WAYS]], who: &str, now: u64, secs: u32) -> bool {
    let mut h = DefaultHasher::new();
    who.hash(&mut h);
    let h = h.finish();
    let Some(place) = kept.get(h as usize % kept.len().max(1)) else { return true };
    let (mark, now) = ((h >> 32) as u32, now as u32);
    let mut free = None;
    for w in place {
        let v = w.load(Relaxed);
        let fresh = v != 0 && now.wrapping_sub(v as u32) < secs;
        if fresh && (v >> 32) as u32 == mark {
            return false;
        }
        if !fresh && free.is_none() {
            free = Some(w);
        }
    }
    let Some(w) = free else { return false };
    w.store(u64::from(mark) << 32 | u64::from(now), Relaxed);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(n: usize) -> Vec<[AtomicU64; WAYS]> {
        (0..n).map(|_| Default::default()).collect()
    }

    #[test]
    fn once_a_minute() {
        let k = kept(512);
        for t in 0..180 {
            assert_eq!(say(&k, "203.0.113.9", 1_800_000_000 + t, 60), t % 60 == 0, "{t}");
        }
    }

    /// Bans that share a place do not push each other out: as many lines as bans.
    #[test]
    fn many_at_once() {
        for (places, bans) in [(1024, 1000), (1, WAYS)] {
            let k = kept(places);
            let mut lines = 0;
            for t in 0..60 {
                for i in 0..bans {
                    lines += usize::from(say(&k, &format!("198.51.{}.{}", i / 256, i % 256), 1_800_000_000 + t, 60));
                }
            }
            assert_eq!(lines, bans);
        }
    }

    #[test]
    fn a_full_place_says_no_more_than_it_holds() {
        let k = kept(1);
        let lines = (0..5000).filter(|i| say(&k, &i.to_string(), 1_800_000_000, 60)).count();
        assert_eq!(lines, WAYS);
        assert!(say(&k, "later", 1_800_000_060, 60));
    }
}
