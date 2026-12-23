//! `ClaimWait`: a claim is reported only when one hold lasted.

use cfm_certs::ClaimWait;

const LIMIT: u64 = 300;

/// Refused at every tick (10 s) from `from` to `to`; when it was reported.
fn refused_ticks(w: &mut ClaimWait, holder: u64, from: u64, to: u64) -> Vec<u64> {
    let mut said = Vec::new();
    for now in (from..=to).step_by(10) {
        if w.refused(holder, now, LIMIT) {
            said.push(now);
        }
        w.tick_end();
    }
    said
}

#[test]
fn a_hold_met_at_every_tick_is_reported_once() {
    let mut w = ClaimWait::default();
    assert_eq!(refused_ticks(&mut w, 7, 0, 1000), [310]);
}

#[test]
fn two_short_collisions_with_one_holder_are_not_one_hold() {
    // virgo, 2026-12-23: the same worker met at 01:39:58 and at 01:49:58
    let mut w = ClaimWait::default();
    assert!(!w.refused(7, 0, LIMIT));
    w.tick_end();
    for _ in 0..59 {
        w.tick_end();
    }
    assert!(!w.refused(7, 600, LIMIT));
    w.tick_end();
    // and the second one counts from its own start
    assert_eq!(refused_ticks(&mut w, 7, 610, 1000), [910]);
}

#[test]
fn one_tick_without_a_refusal_ends_the_hold() {
    let mut w = ClaimWait::default();
    assert!(refused_ticks(&mut w, 7, 0, 300).is_empty());
    w.tick_end();
    assert!(refused_ticks(&mut w, 7, 320, 620).is_empty());
}

#[test]
fn taking_the_claim_ends_the_hold() {
    let mut w = ClaimWait::default();
    assert!(!w.refused(7, 0, LIMIT));
    w.taken();
    // refused again in the same tick: a new hold
    assert!(!w.refused(7, 1, LIMIT));
    w.tick_end();
    assert_eq!(refused_ticks(&mut w, 7, 10, 400), [310]);
}

#[test]
fn another_holder_is_another_hold() {
    let mut w = ClaimWait::default();
    assert!(refused_ticks(&mut w, 7, 0, 300).is_empty());
    assert_eq!(refused_ticks(&mut w, 8, 310, 1000), [620]);
}

#[test]
fn a_new_hold_after_a_reported_one_is_reported_too() {
    let mut w = ClaimWait::default();
    assert_eq!(refused_ticks(&mut w, 7, 0, 400), [310]);
    w.tick_end();
    assert_eq!(refused_ticks(&mut w, 7, 1000, 1400), [1310]);
}

#[test]
fn several_refusals_in_one_tick_are_one() {
    let mut w = ClaimWait::default();
    let mut said = 0;
    for now in (0..=600).step_by(10) {
        for _ in 0..3 {
            said += usize::from(w.refused(7, now, LIMIT));
        }
        w.tick_end();
    }
    assert_eq!(said, 1);
}

#[test]
fn an_interval_longer_than_the_limit_needs_three_ticks() {
    let mut w = ClaimWait::default();
    let mut said = Vec::new();
    for now in [0, 600, 1200, 1800] {
        // twice in a tick is still one tick
        for _ in 0..2 {
            if w.refused(7, now, LIMIT) {
                said.push(now);
            }
        }
        w.tick_end();
    }
    assert_eq!(said, [1200]);
}
