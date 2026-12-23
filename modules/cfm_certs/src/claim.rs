//! When a claim that stays busy is worth a warning.
//!
//! The loader tries the claim and never waits on it, so what it sees of a
//! holder is one refused try at a time. A worker that still needs the claim
//! tries again at every tick; a tick that was refused nothing shows that the
//! hold it met before has ended (or no longer matters to it). So only
//! refusals at consecutive ticks, by the same holder, count as one hold. Two
//! short collisions with the same worker, ten minutes apart (two workers'
//! rechecks), once read as a hold of ten minutes (virgo, 2026-12-23).

/// Ticks a hold must have been met at before it is reported: with an
/// `interval=` longer than the limit, two collisions alone would pass it.
const MIN_TICKS: u32 = 3;

/// The hold a worker has been refused by, tick after tick.
#[derive(Debug, Default)]
pub struct ClaimWait {
    /// the holder and when it was first met (monotonic seconds)
    hold: Option<(u64, u64)>,
    said: bool,
    /// ticks before this one that the hold was met at
    ticks: u32,
    /// refused in the current tick
    refused: bool,
}

impl ClaimWait {
    /// The claim was taken: no hold is left.
    pub fn taken(&mut self) {
        *self = Self::default();
    }

    /// A try refused by `holder` at `now`. Whether to report it: once per
    /// hold, when it has lasted over `limit` seconds and `MIN_TICKS` ticks.
    pub fn refused(&mut self, holder: u64, now: u64, limit: u64) -> bool {
        self.refused = true;
        match self.hold {
            Some((who, since)) if who == holder => {
                let report = !self.said
                    && self.ticks + 1 >= MIN_TICKS
                    && now.saturating_sub(since) > limit;
                self.said |= report;
                report
            }
            _ => {
                self.hold = Some((holder, now));
                self.said = false;
                self.ticks = 0;
                false
            }
        }
    }

    /// The end of a tick: one that was refused nothing ends the hold.
    pub fn tick_end(&mut self) {
        if self.refused {
            self.refused = false;
            self.ticks = self.ticks.saturating_add(1);
        } else {
            *self = Self::default();
        }
    }
}
