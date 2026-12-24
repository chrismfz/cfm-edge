//! Readers without a lock: how a handshake reads the store's current half
//! while one process loads the next, with no lock between them (cfm-edge
//! ROADMAP.md §4, a phase 4 prerequisite).
//!
//! The store lives in shared memory: a header and two halves. One process
//! at a time (the loader, under its claim) writes the idle half and then
//! makes it current; every worker reads the current half for a handshake.
//! A data lock used to keep the two apart, so a lookup that met another
//! worker's lookup or a publish answered "busy" (and the Lua served). In
//! phase 4 nothing is left to serve a busy answer, so the reader takes no
//! lock; instead the writer never touches a half a reader may be in:
//!
//! - the store's state is ONE word (`pack`): the generation (one per
//!   publish), the current blob's flags and its half. A reader takes all
//!   three in one load, so they always describe the same publish.
//! - each process has a slot of its own (`Readers::claim`). A reader stores
//!   the state word it read into its slot (`pin`), reads the state again,
//!   and enters the half only when it has not changed: a writer that made
//!   another half current in between is seen, and the reader tries again.
//! - the writer, before it writes or zeroes a half (`Readers::busy`), looks
//!   for a slot that names that half, and waits for it to clear. The two
//!   sides are Dekker's: the reader stores its slot and then loads the
//!   state, the writer stores the state and then loads the slots, all four
//!   `SeqCst`, so at least one of them sees the other.
//!
//! A half is therefore never written while a reader is in it: a reader
//! reads it in place, as under the lock, with no torn read to guard
//! against. A reader that dies in a half (a crash mid-lookup) would hold it
//! for ever; its slot names its process (pid and start time), and the
//! writer clears a slot whose process is gone (`dead`, from the caller).
//! A live reader is never cleared: a writer that cannot wait gives up the
//! write and tries later.
//!
//! No `unsafe` here and nothing that blocks: the waiting, and what "dead"
//! means, are the caller's (`ngx_cfm`'s certs.rs).

use core::sync::atomic::{AtomicU64, Ordering};

/// Slots in a store's header: one per worker process, old workers draining
/// after a reload included. 24 bytes each.
pub const SLOTS: usize = 256;

/// A state word's half when nothing is loaded.
pub const NO_HALF: u32 = 3;

const HALF_BITS: u32 = 2;
const FLAG_BITS: u32 = 6;
const FLAG_MASK: u64 = (1 << FLAG_BITS) - 1;
const HALF_MASK: u64 = (1 << HALF_BITS) - 1;
const GEN_SHIFT: u32 = HALF_BITS + FLAG_BITS;

/// The largest generation a state word holds (56 bits: a publish a second
/// for two billion years).
pub const GEN_MAX: u64 = u64::MAX >> GEN_SHIFT;

/// The state word: `generation` (at most GEN_MAX), `flags` (6 bits) and the
/// current `half` (0, 1, or NO_HALF). Out-of-range values are cut to their
/// bits; the caller passes valid ones.
pub const fn pack(generation: u64, flags: u32, half: u32) -> u64 {
    ((generation & GEN_MAX) << GEN_SHIFT)
        | (((flags as u64) & FLAG_MASK) << HALF_BITS)
        | ((half as u64) & HALF_MASK)
}

/// The state word of an empty store (nothing loaded, generation 0).
pub const EMPTY: u64 = pack(0, 0, NO_HALF);

pub const fn generation(s: u64) -> u64 {
    s >> GEN_SHIFT
}

pub const fn flags(s: u64) -> u32 {
    ((s >> HALF_BITS) & FLAG_MASK) as u32
}

pub const fn half(s: u64) -> u32 {
    (s & HALF_MASK) as u32
}

/// One process's slot: `owner` names the process (`owner_word`), 0 when
/// free; `pinned` is the state word it is reading under, 0 when it is in no
/// half.
#[repr(C)]
pub struct Slot {
    pub owner: AtomicU64,
    pub pinned: AtomicU64,
    /// not 0 while the process is in the certificate callback: MARK_IN from
    /// `enter`, then what it is working on (`working_on`). A mark whose
    /// process is gone is one that died there (`fallen`)
    pub mark: AtomicU64,
}

/// The slots, in the store's header.
#[repr(C)]
pub struct Readers {
    pub slots: [Slot; SLOTS],
}

/// A mark that says only that the process is in the callback.
pub const MARK_IN: u64 = 1;

impl Default for Readers {
    fn default() -> Self {
        Readers {
            slots: core::array::from_fn(|_| Slot {
                owner: AtomicU64::new(0),
                pinned: AtomicU64::new(0),
                mark: AtomicU64::new(0),
            }),
        }
    }
}

/// A process's name in a slot: its pid and the low 32 bits of its start
/// time (so a pid the kernel gives again is another owner). Never 0 for a
/// real pid.
pub const fn owner_word(pid: u32, start: u64) -> u64 {
    ((start & 0xffff_ffff) << 32) | pid as u64
}

pub const fn owner_pid(owner: u64) -> u32 {
    owner as u32
}

pub const fn owner_start(owner: u64) -> u32 {
    (owner >> 32) as u32
}

/// A process's start time (clock ticks since boot, field 22) and whether it
/// is a zombie or dead (state Z or X), from the text of its
/// `/proc/<pid>/stat`. The command name (field 2) is in parentheses and may
/// hold anything, spaces and parentheses included: the fields are counted
/// after the LAST ')'. None for anything else.
pub fn parse_stat(text: &[u8]) -> Option<(u64, bool)> {
    let close = text.iter().rposition(|&c| c == b')')?;
    let mut fields = text[close + 1..]
        .split(|c| c.is_ascii_whitespace())
        .filter(|f| !f.is_empty());
    // field 3 is the state; field 22 the start time, 19 further on
    let state = fields.next()?;
    let start = fields.nth(18)?;
    if start.is_empty() || !start.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let start: u64 = core::str::from_utf8(start).ok()?.parse().ok()?;
    Some((start, state == b"Z" || state == b"X"))
}

/// What `Readers::busy` found for one half.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Busy {
    /// slots of live processes still in the half
    pub live: usize,
    /// slots in the half whose process was dead, now cleared
    pub freed: usize,
    /// the pid of one live reader still in it (0: none), for a log line
    pub pid: u32,
}

/// How many times `pin` reads the state again when it changed under it
/// before it gives up (a publish every few seconds at most: one retry is
/// nearly always enough).
pub const PIN_TRIES: usize = 4;

impl Readers {
    /// Takes a slot for the process `owner` (`owner_word`, not 0): a free
    /// one, else one whose process `dead` says is gone. None when every slot
    /// is a live process's (the caller then reads nothing and says so).
    pub fn claim(&self, owner: u64, dead: impl Fn(u64) -> bool) -> Option<usize> {
        if owner == 0 {
            return None;
        }
        for (i, s) in self.slots.iter().enumerate() {
            if s.owner.load(Ordering::Acquire) == owner {
                s.pinned.store(0, Ordering::SeqCst);
                s.mark.store(0, Ordering::Release);
                return Some(i);
            }
        }
        for (i, s) in self.slots.iter().enumerate() {
            if s.owner
                .compare_exchange(0, owner, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                s.pinned.store(0, Ordering::SeqCst);
                s.mark.store(0, Ordering::Release);
                return Some(i);
            }
        }
        for (i, s) in self.slots.iter().enumerate() {
            let o = s.owner.load(Ordering::Acquire);
            if o != 0
                && dead(o)
                && s.owner
                    .compare_exchange(o, owner, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                s.pinned.store(0, Ordering::SeqCst);
                s.mark.store(0, Ordering::Release);
                return Some(i);
            }
        }
        None
    }

    /// Gives the slot back (a worker that exits). Only its owner's.
    pub fn release(&self, i: usize, owner: u64) {
        if let Some(s) = self.slots.get(i) {
            if s.owner.load(Ordering::Acquire) == owner {
                s.pinned.store(0, Ordering::SeqCst);
                let _ = s.owner.compare_exchange(owner, 0, Ordering::AcqRel, Ordering::Acquire);
            }
        }
    }

    /// The reader's side: reads `state` and pins it in slot `i`. Some(word)
    /// when the word read is the current one AND pinned (the reader may
    /// read its half until `unpin`); for an empty store (`half == NO_HALF`)
    /// the word is returned unpinned. None when the state changed under
    /// every try (the slot is left unpinned) or `i` is not a slot.
    pub fn pin(&self, i: usize, state: &AtomicU64) -> Option<u64> {
        let slot = self.slots.get(i)?;
        for _ in 0..PIN_TRIES {
            let s = state.load(Ordering::SeqCst);
            if half(s) > 1 {
                slot.pinned.store(0, Ordering::SeqCst);
                return Some(s);
            }
            slot.pinned.store(s, Ordering::SeqCst);
            if state.load(Ordering::SeqCst) == s {
                return Some(s);
            }
        }
        slot.pinned.store(0, Ordering::SeqCst);
        None
    }

    /// The reader leaves its half.
    pub fn unpin(&self, i: usize) {
        if let Some(s) = self.slots.get(i) {
            s.pinned.store(0, Ordering::Release);
        }
    }

    /// The process of slot `i` goes into code it may not come out of.
    pub fn enter(&self, i: usize) {
        if let Some(s) = self.slots.get(i) {
            s.mark.store(MARK_IN, Ordering::Release);
        }
    }

    /// What it is working on in there, for `fallen` to name if it does not
    /// come out: any value but 0 (out) and MARK_IN (not known), which are
    /// taken as MARK_IN.
    pub fn working_on(&self, i: usize, what: u64) {
        if let Some(s) = self.slots.get(i) {
            s.mark.store(what.max(MARK_IN), Ordering::Release);
        }
    }

    /// And is out again.
    pub fn leave(&self, i: usize) {
        if let Some(s) = self.slots.get(i) {
            s.mark.store(0, Ordering::Release);
        }
    }

    /// The processes that died between `enter` and `leave` since the last
    /// call by anyone: `died` gets each one's mark, once. Called before
    /// `claim`, which may take a dead process's slot.
    pub fn fallen(&self, dead: impl Fn(u64) -> bool, mut died: impl FnMut(u64)) {
        self.slots
            .iter()
            .filter_map(|s| {
                let m = s.mark.load(Ordering::Acquire);
                (m != 0 && {
                    let o = s.owner.load(Ordering::Acquire);
                    // the owner again after the mark is taken: a new one
                    // may have claimed the slot and gone in meanwhile, and
                    // its mark is no death. That one mark is lost, and
                    // with it the dead one's: one crash not counted, in a
                    // window of nanoseconds, not one counted twice
                    (o == 0 || dead(o))
                        && s.mark
                            .compare_exchange(m, 0, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        && s.owner.load(Ordering::Acquire) == o
                })
                .then_some(m)
            })
            .for_each(&mut died);
    }

    /// The writer's side, after it changed the state (or before it writes
    /// an idle half): the slots still in `which` half. With `dead`, a slot
    /// whose process is gone is cleared and counted as freed; without it
    /// (the fast loop) every pinned slot counts as live.
    pub fn busy(&self, which: u32, dead: Option<&dyn Fn(u64) -> bool>) -> Busy {
        let mut b = Busy::default();
        for s in &self.slots {
            let p = s.pinned.load(Ordering::SeqCst);
            if p == 0 || half(p) != which {
                continue;
            }
            let o = s.owner.load(Ordering::Acquire);
            if let Some(dead) = dead {
                if o == 0 || dead(o) {
                    // only this pin (the CAS on its word). A new owner that
                    // took the slot and pinned the same word meanwhile may
                    // lose it: harmless, `busy` is asked only of a half that
                    // is not current, which a new pin cannot enter
                    if s.pinned
                        .compare_exchange(p, 0, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        b.freed += 1;
                        continue;
                    }
                    // it moved on: read it again next time
                    b.live += 1;
                    continue;
                }
            }
            b.live += 1;
            if b.pid == 0 {
                b.pid = owner_pid(o);
            }
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_round_trips() {
        for &(g, f, h) in &[(0, 0, NO_HALF), (1, 0, 0), (7, 5, 1), (GEN_MAX, 63, 1)] {
            let s = pack(g, f, h);
            assert_eq!((generation(s), flags(s), half(s)), (g, f, h));
        }
        assert_eq!(half(EMPTY), NO_HALF);
        assert_eq!(generation(EMPTY), 0);
    }

    #[test]
    fn parse_stat_reads_fields_after_the_last_paren() {
        let line = |comm: &str, state: &str, start: &str| {
            format!("1234 ({comm}) {state} 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 {start} 99 100\n")
        };
        assert_eq!(parse_stat(line("nginx", "S", "777").as_bytes()), Some((777, false)));
        assert_eq!(parse_stat(line("a) b (c", "R", "5").as_bytes()), Some((5, false)));
        assert_eq!(parse_stat(line(") Z 1 2", "S", "42").as_bytes()), Some((42, false)));
        assert_eq!(parse_stat(line("x", "Z", "8").as_bytes()), Some((8, true)));
        assert_eq!(parse_stat(line("x", "X", "8").as_bytes()), Some((8, true)));
        assert_eq!(parse_stat(line("x", "S", "-1").as_bytes()), None);
        assert_eq!(parse_stat(b"1234 (x) S 1 2"), None);
        assert_eq!(parse_stat(b"no paren"), None);
        assert_eq!(parse_stat(b""), None);
    }

    #[test]
    fn a_pinned_word_is_never_zero() {
        // half 0 with generation 0 and no flags is 0: the loader's first
        // publish is generation 1, so no pinned word is 0
        assert_eq!(pack(0, 0, 0), 0);
        assert_ne!(pack(1, 0, 0), 0);
    }
}
