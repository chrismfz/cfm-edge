//! The lock-free reader's protocol (`readers.rs`) under real threads: one
//! writer publishes into the idle half, readers read the current half with
//! no lock. A reader must never see a half that is being written or zeroed:
//! every word it reads equals the generation it pinned.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cfm_certs::readers::{self, owner_word, pack, Readers, EMPTY, NO_HALF};

const WORDS: usize = 512;
/// What a zeroed half holds here: a value no generation has
const POISON: u64 = u64::MAX;

struct Store {
    state: AtomicU64,
    halves: [Vec<AtomicU64>; 2],
    readers: Readers,
}

fn store() -> Arc<Store> {
    let half = || (0..WORDS).map(|_| AtomicU64::new(POISON)).collect::<Vec<_>>();
    Arc::new(Store {
        state: AtomicU64::new(EMPTY),
        halves: [half(), half()],
        readers: Readers::default(),
    })
}

fn never_dead(_: u64) -> bool {
    false
}

/// The writer's wait: until no slot is in `half`. Bounded: a reader that
/// failed its assertion while pinned never unpins, and the test must fail,
/// not hang.
fn wait_out(s: &Store, half: u32) {
    let t = Instant::now();
    while s.readers.busy(half, None).live > 0 {
        assert!(t.elapsed() < Duration::from_secs(5), "a reader stayed in half {half}");
        std::hint::spin_loop();
    }
}

fn publish(s: &Store, generation: u64) {
    let cur = s.state.load(Ordering::SeqCst);
    let target: u32 = if readers::half(cur) == 0 { 1 } else { 0 };
    // a reader of an older generation may still be in the idle half
    wait_out(s, target);
    for w in &s.halves[target as usize] {
        w.store(generation, Ordering::Relaxed);
    }
    s.state.store(pack(generation, (generation % 8) as u32, target), Ordering::SeqCst);
    let old = readers::half(cur);
    if old <= 1 {
        wait_out(s, old);
        for w in &s.halves[old as usize] {
            w.store(POISON, Ordering::Relaxed);
        }
    }
}

#[test]
fn readers_never_see_a_half_being_written() {
    let s = store();
    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let mut hs = Vec::new();
    for r in 0..4u32 {
        let (s, stop, reads) = (s.clone(), stop.clone(), reads.clone());
        hs.push(thread::spawn(move || {
            let slot = s.readers.claim(owner_word(1000 + r, 1), never_dead).unwrap();
            let mut last = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let Some(w) = s.readers.pin(slot, &s.state) else {
                    continue;
                };
                let h = readers::half(w);
                if h == NO_HALF {
                    continue;
                }
                let g = readers::generation(w);
                assert_eq!(readers::flags(w), (g % 8) as u32, "flags of another publish");
                assert!(g >= last, "the generation went back: {g} < {last}");
                last = g;
                for (i, x) in s.halves[h as usize].iter().enumerate() {
                    let v = x.load(Ordering::Relaxed);
                    assert_eq!(v, g, "word {i} of half {h}: {v} under generation {g}");
                }
                s.readers.unpin(slot);
                reads.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    let t = Instant::now();
    let mut g = 0u64;
    while t.elapsed() < Duration::from_millis(1500) || g < 2000 {
        g += 1;
        publish(&s, g);
    }
    stop.store(true, Ordering::Relaxed);
    for h in hs {
        h.join().unwrap();
    }
    assert!(reads.load(Ordering::Relaxed) > 1000, "too few reads to mean anything");
}

#[test]
fn pin_on_an_empty_store_takes_no_half() {
    let s = store();
    let slot = s.readers.claim(owner_word(1, 1), never_dead).unwrap();
    let w = s.readers.pin(slot, &s.state).unwrap();
    assert_eq!(readers::half(w), NO_HALF);
    assert_eq!(s.readers.busy(0, None).live + s.readers.busy(1, None).live, 0);
}

#[test]
fn a_pin_holds_its_half_until_unpinned() {
    let s = store();
    publish(&s, 1);
    let slot = s.readers.claim(owner_word(7, 9), never_dead).unwrap();
    let w = s.readers.pin(slot, &s.state).unwrap();
    let h = readers::half(w);
    let b = s.readers.busy(h, None);
    assert_eq!((b.live, b.pid), (1, 7));
    assert_eq!(s.readers.busy(1 - h, None).live, 0);
    s.readers.unpin(slot);
    assert_eq!(s.readers.busy(h, None).live, 0);
}

#[test]
fn a_dead_readers_pin_is_cleared_a_live_ones_never() {
    let s = store();
    publish(&s, 1);
    let dead_owner = owner_word(11, 5);
    let live_owner = owner_word(12, 5);
    let a = s.readers.claim(dead_owner, never_dead).unwrap();
    let b = s.readers.claim(live_owner, never_dead).unwrap();
    let w = s.readers.pin(a, &s.state).unwrap();
    s.readers.pin(b, &s.state).unwrap();
    let h = readers::half(w);
    let is_dead = |o: u64| o == dead_owner;
    let r = s.readers.busy(h, Some(&is_dead));
    assert_eq!((r.live, r.freed, r.pid), (1, 1, 12));
    // the dead one's slot is free of its pin; the live one still holds
    let r = s.readers.busy(h, Some(&is_dead));
    assert_eq!((r.live, r.freed), (1, 0));
}

#[test]
fn claim_takes_a_free_slot_then_a_dead_ones_never_a_live_ones() {
    let r = Readers::default();
    for i in 0..readers::SLOTS {
        assert_eq!(r.claim(owner_word(100 + i as u32, 1), never_dead), Some(i));
    }
    // full of live processes: none
    assert_eq!(r.claim(owner_word(9999, 1), never_dead), None);
    // the same process asks again: its own slot
    assert_eq!(r.claim(owner_word(105, 1), never_dead), Some(5));
    // one is dead: its slot, with its pin cleared
    r.slots[3].pinned.store(pack(1, 0, 0), Ordering::SeqCst);
    let dead = |o: u64| o == owner_word(103, 1);
    assert_eq!(r.claim(owner_word(9999, 1), dead), Some(3));
    assert_eq!(r.slots[3].pinned.load(Ordering::SeqCst), 0);
    // a released slot is free again, and only its owner releases it
    r.release(7, owner_word(1, 1));
    assert_eq!(r.claim(owner_word(8888, 1), never_dead), None);
    r.release(7, owner_word(107, 1));
    assert_eq!(r.claim(owner_word(8888, 1), never_dead), Some(7));
    // owner 0 is no process
    assert_eq!(Readers::default().claim(0, never_dead), None);
}

#[test]
fn a_pid_given_again_is_another_owner() {
    assert_ne!(owner_word(42, 1000), owner_word(42, 2000));
    assert_eq!(readers::owner_pid(owner_word(42, 1000)), 42);
    assert_eq!(readers::owner_start(owner_word(42, 1000)), 1000);
}

#[test]
fn pin_gives_up_on_a_slot_that_is_not_one() {
    let s = store();
    assert!(s.readers.pin(readers::SLOTS, &s.state).is_none());
}

/// A process that died in the callback is told once, with what it was
/// working on; one that came out, or lives, is not.
#[test]
fn fallen_tells_what_the_dead_were_working_on() {
    let r = Readers::default();
    let alive = owner_word(10, 1);
    let of = |n: u32| owner_word(n, 1);
    let slot = |o| r.claim(o, |_| false).unwrap();
    let (a, b, c, d) = (slot(alive), slot(of(11)), slot(of(12)), slot(of(13)));
    r.enter(a);
    r.working_on(a, 77);
    r.enter(b);
    r.enter(c);
    r.working_on(c, 99);
    r.enter(d);
    r.working_on(d, 5);
    r.leave(d);
    let told = || {
        let mut v = Vec::new();
        r.fallen(|o| o != alive, |m| v.push(m));
        v
    };
    assert_eq!(told(), [readers::MARK_IN, 99]);
    assert_eq!(told(), [] as [u64; 0]);
    r.working_on(c, 0);
    assert_eq!(told(), [readers::MARK_IN]);
}
