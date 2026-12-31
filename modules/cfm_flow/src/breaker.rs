//! Whether the daemon is asked at all. When it hangs or is away, each question would cost its visitor the whole wait. So after
//! [`FAILS`] in a row that it did not answer it is left alone for [`REST_MS`], and asked again then. An answer of any kind, an
//! error too, is an answer. All workers have one of these, and it is changed only under a lock.

pub const FAILS: u32 = 3;
/// Of the failures in a row, the first is forgotten after so long.
pub const WINDOW_MS: u64 = 10_000;
pub const REST_MS: u64 = 3_000;
/// Each of the two lines in the log is written once in so long.
pub const SAY_MS: u64 = 60_000;

/// Zeroed: closed, and nothing was said yet. Times in ms, of one clock for all workers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Breaker {
    fails: u32,
    _pad: u32,
    since: u64,
    until: u64,
    /// `said[0]`: that it opened, `[1]`: that it closed; until when not again
    said: [u64; 2],
}

/// To be said in the log.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Say {
    Opened,
    Closed,
}

impl Breaker {
    pub fn is_open(&self, now: u64) -> bool {
        // (a time too far off is another clock's: the edge was started anew over a store that stayed)
        self.until > now && self.until - now <= REST_MS
    }

    fn say(&mut self, i: usize, now: u64, what: Say) -> Option<Say> {
        let again = self.said[i];
        if again > now && again - now <= SAY_MS {
            return None;
        }
        self.said[i] = now + SAY_MS;
        Some(what)
    }

    pub fn answered(&mut self, now: u64) -> Option<Say> {
        self.fails = 0;
        if core::mem::take(&mut self.until) == 0 {
            return None;
        }
        self.say(1, now, Say::Closed)
    }

    pub fn silent(&mut self, now: u64) -> Option<Say> {
        if self.fails == 0 || now.saturating_sub(self.since) >= WINDOW_MS || self.since > now {
            (self.fails, self.since) = (0, now);
        }
        self.fails += 1;
        if self.fails < FAILS {
            return None;
        }
        self.fails = 0;
        self.until = now + REST_MS;
        self.say(0, now, Say::Opened)
    }

    /// Whether [`Self::answered`] would change anything.
    pub fn quiet(&self) -> bool {
        self.fails == 0 && self.until == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_and_closes() {
        let mut b = Breaker::default();
        assert!(b.quiet() && !b.is_open(5));
        assert_eq!((b.silent(1000), b.silent(1001)), (None, None));
        assert_eq!(b.answered(1002), None);
        // only those in a row count
        assert_eq!((b.silent(1003), b.silent(1004)), (None, None));
        assert!(!b.is_open(1004));
        assert_eq!(b.silent(1005), Some(Say::Opened));
        assert!(b.is_open(1005) && b.is_open(4004) && !b.is_open(4005) && !b.quiet());
        // asked again after its rest, still nothing: three more, and it is not said again
        assert_eq!((b.silent(4005), b.silent(4006)), (None, None));
        assert!(!b.is_open(4006));
        assert_eq!(b.silent(4007), None);
        assert!(b.is_open(4008));
        assert_eq!(b.answered(8000), Some(Say::Closed));
        assert!(b.quiet());
        // a minute later it may be said again
        for i in 0..3 {
            assert_eq!(b.silent(62_000 + i).is_some(), i == 2);
        }
    }

    #[test]
    fn old_failures_are_forgotten() {
        let mut b = Breaker::default();
        b.silent(0);
        b.silent(9_000);
        assert_eq!(b.silent(10_000), None);
        assert!(!b.is_open(10_001));
        // a clock that began anew
        let mut b = Breaker::default();
        for _ in 0..3 {
            b.silent(1_000_000);
        }
        assert!(!b.is_open(10));
        b.silent(10);
        b.silent(11);
        assert!(!b.is_open(12));
    }
}
