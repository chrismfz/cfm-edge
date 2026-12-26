//! The `rx` operator: one regular expression, searched in linear time.
//!
//! The syntax is the `regex` crate's, on bytes: `.` is any byte
//! but `\n`, `\w`, `\s`, `\b` and `(?i)` are ASCII's. `(?u:.)` is a UTF-8
//! character. No backreferences, no `(?=` or `(?<=`.
//!
//! The engine is the lazy DFA of `regex-automata`, which `regex` itself runs on.
//! It computes a transition the first time an input needs it and keeps it, so an
//! ordinary value costs a table lookup a byte, and one chosen against the
//! pattern can need a new transition for every byte. Those are the work a
//! sender decides, so the search here is our own walk over that DFA, which pays
//! for each one as it is computed and stops when the request can pay no more.
//! `regex` has no such limit, and does not say what a pattern takes in memory.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use regex_automata::hybrid::{
    dfa::{self, DFA},
    LazyStateID,
};
use regex_automata::nfa::thompson::{self, State};
use regex_automata::util::look::Look;
use regex_automata::util::primitives::StateID;
use regex_automata::util::syntax;
use regex_automata::Input;
use regex_syntax::hir::{
    literal::{ExtractKind, Extractor},
    Hir,
};

/// The longest pattern.
pub const MAX_PATTERN: usize = 4096;
/// The most a pattern's NFA may take: about 2 700 states. `(?:…){1000}` of
/// anything passes it.
const NFA_BYTES: usize = 64 << 10;
/// The most the DFA keeps in one worker, by its own count: full, it starts afresh
/// and goes on. That count leaves out what its tables have room for.
const CACHE: usize = 128 << 10;
/// What [`Kept::states`] takes beside it, at most: a table of 4096 places, for
/// the 2 400 smallest states [`CACHE`] can hold.
const STATES: usize = 56 << 10;
/// What a pattern keeps in one worker: about the most (a few keep 10 % more).
pub const KEPT: usize = 2 * CACHE + STATES;
/// The most steps [`Price::new`] takes over a pattern.
const PRICE_WORK: usize = 200_000;

pub struct Rx {
    dfa: DFA,
    price: Price,
    /// It looks for the value's end (`$`, `\z`).
    pub at_end: bool,
    /// One of these is in all it matches, in some case of its letters. None: it cannot say.
    pub strings: Vec<Vec<u8>>,
    /// It looks at the byte behind a match (`\b`, `\B`).
    at_next: bool,
    /// What was computed so far, made on first use (one per worker: nginx forks
    /// after the file is read, and a worker is one thread).
    kept: Mutex<Option<Kept>>,
}

struct Kept {
    cache: dfa::Cache,
    /// Of each state of the cache: what computing a transition from it costs,
    /// and whether the one at the value's end is there (the DFA does not say).
    states: HashMap<LazyStateID, (u32, bool)>,
}

/// What a search says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    No,
    /// A match, and where the one that ends first ends.
    At(usize),
    /// The work left does not pay for the answer, or the bytes behind `s` decide
    /// it.
    Unread,
}

struct TooMuch;

/// What every match opens with, or ends with: the one whose shortest string is longer.
fn strings(hir: &Hir) -> Vec<Vec<u8>> {
    let of = |kind| {
        let seq = Extractor::new().kind(kind).extract(hir);
        let l = seq.literals().unwrap_or_default();
        let mut l: Vec<Vec<u8>> = l.iter().map(|s| s.as_bytes().to_ascii_lowercase()).collect();
        l.sort();
        l.dedup();
        l
    };
    let short = |l: &Vec<Vec<u8>>| l.iter().map(Vec::len).min().unwrap_or(0);
    let (opens, ends) = (of(ExtractKind::Prefix), of(ExtractKind::Suffix));
    let l = if short(&ends) > short(&opens) { ends } else { opens };
    // two bytes stand in any text
    if short(&l) < 3 {
        return Vec::new();
    }
    l
}

impl Rx {
    pub fn new(pattern: &str) -> Result<Rx, String> {
        if pattern.is_empty() || pattern.len() > MAX_PATTERN {
            return Err(format!("a pattern of 1 to {MAX_PATTERN} bytes"));
        }
        let syn = syntax::Config::new()
            .unicode(false)
            .utf8(false)
            .nest_limit(50);
        let hir = syntax::parse_with(pattern, &syn).map_err(|e| one_line(&e.to_string()))?;
        let ends = [Look::End, Look::EndLF, Look::EndCRLF].map(Look::as_repr);
        let starts = [Look::Start, Look::StartLF].map(Look::as_repr);
        let looks = hir.properties().look_set();
        let at_end = looks.iter().any(|l| ends.contains(&l.as_repr()));
        let at_next = looks.iter().any(|l| !starts.contains(&l.as_repr()));
        let nfa = thompson::Config::new()
            .utf8(false)
            .nfa_size_limit(Some(NFA_BYTES))
            .which_captures(thompson::WhichCaptures::None);
        let dfa = DFA::builder()
            .syntax(syn)
            .thompson(nfa)
            .configure(dfa::Config::new().cache_capacity(CACHE))
            .build(pattern)
            .map_err(|e| {
                let (mut s, mut e) = (e.to_string(), std::error::Error::source(&e));
                while let Some(x) = e {
                    s = format!("{s}: {x}");
                    e = x.source();
                }
                one_line(&s)
            })?;
        Ok(Rx {
            price: Price::new(&dfa),
            dfa,
            at_end,
            strings: strings(&hir),
            at_next,
            kept: Mutex::new(None),
        })
    }

    /// What it may take: the pattern's, once, and what it keeps in each worker.
    pub fn memory(&self) -> usize {
        let price = self.price.reach.len() * size_of::<u32>();
        self.dfa.memory_usage() + self.dfa.get_nfa().memory_usage() + price + KEPT
    }

    /// Start afresh: a search that did not end may have left the two tables of
    /// [`Kept`] apart.
    pub(crate) fn forget(&self) {
        *self.kept.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.kept.clear_poison();
    }

    /// Whether `s` holds a match, and where. `more`: more bytes follow it.
    /// `left`: the work it may do besides reading `s` once; what it did is taken
    /// off.
    pub fn find(&self, s: &[u8], more: bool, left: &mut usize) -> Found {
        if more && self.at_end {
            return Found::Unread;
        }
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = kept.get_or_insert_with(|| Kept {
            cache: self.dfa.create_cache(),
            states: HashMap::new(),
        });
        self.walk(s, more, kept, left).unwrap_or(Found::Unread)
    }

    /// A state says "match" one byte late, so that it can look ahead: a match
    /// that ends with `s` shows after one more.
    fn walk(&self, s: &[u8], more: bool, k: &mut Kept, left: &mut usize) -> Result<Found, TooMuch> {
        // what follows decides a look-around by what kind of byte it is: one of
        // a word, a `\n` or another
        let next: &[Option<u8>] = match more && self.at_next {
            true => &[Some(b'a'), Some(b' '), Some(b'\n')],
            false => &[None],
        };
        let (mut hits, mut end) = (0, None);
        for &b in next {
            let clears = k.cache.clear_count();
            let sid = match end {
                Some((sid, c)) if c == clears => sid,
                // the step before filled the cache, and no state is what it was
                _ => match self.scan(s, k, left)? {
                    Ok(sid) => sid,
                    Err(found) => return Ok(found),
                },
            };
            end = Some((sid, k.cache.clear_count()));
            hits += k.compute(self, sid, b, left)?.is_match() as usize;
        }
        Ok(match hits {
            0 => Found::No,
            n if n == next.len() => Found::At(s.len()),
            _ => Found::Unread,
        })
    }

    /// The state after `s`, or the answer when `s` alone gives it.
    fn scan(
        &self,
        s: &[u8],
        k: &mut Kept,
        left: &mut usize,
    ) -> Result<Result<LazyStateID, Found>, TooMuch> {
        let mut sid = k.keep(self, |d, c| {
            d.start_state_forward(c, &Input::new(s))
                .map_err(|_| TooMuch)
        })?;
        for (i, &b) in s.iter().enumerate() {
            // no state here is a match, or dead: those end the walk
            let mut next = self.dfa.next_state_untagged(&k.cache, sid, b);
            if next.is_tagged() {
                if next.is_unknown() {
                    next = k.compute(self, sid, Some(b), left)?;
                }
                if next.is_match() {
                    return Ok(Err(Found::At(i)));
                }
                if next.is_dead() {
                    return Ok(Err(Found::No));
                }
            }
            sid = next;
        }
        Ok(Ok(sid))
    }
}

impl Kept {
    /// Asks the DFA for a state, and notes the price of one it had not.
    fn keep(
        &mut self,
        rx: &Rx,
        ask: impl FnOnce(&DFA, &mut dfa::Cache) -> Result<LazyStateID, TooMuch>,
    ) -> Result<LazyStateID, TooMuch> {
        let (clears, had) = (self.cache.clear_count(), self.cache.memory_usage());
        let sid = ask(&rx.dfa, &mut self.cache)?;
        let has = self.cache.memory_usage();
        if self.cache.clear_count() != clears {
            // the states have other names now; the next ones are priced as they
            // come, and the one or two left at the most there is
            self.states.clear();
        } else if has > had {
            let price = rx.price.of(has - had);
            self.states.entry(sid).or_insert((price, false));
        }
        Ok(sid)
    }

    /// The state after `b` (None: the value's end), paid for unless it is known
    /// to be there.
    #[inline(never)]
    fn compute(
        &mut self,
        rx: &Rx,
        sid: LazyStateID,
        b: Option<u8>,
        left: &mut usize,
    ) -> Result<LazyStateID, TooMuch> {
        let (price, end) = *self.states.get(&sid).unwrap_or(&(rx.price.most, false));
        let there = match b {
            Some(b) => !rx.dfa.next_state_untagged(&self.cache, sid, b).is_unknown(),
            None => end,
        };
        if !there {
            *left = left.checked_sub(price as usize).ok_or(TooMuch)?;
        }
        let clears = self.cache.clear_count();
        let next = self.keep(rx, |d, c| {
            let next = match b {
                Some(b) => d.next_state(c, sid, b),
                None => d.next_eoi_state(c, sid),
            };
            next.map_err(|_| TooMuch)
        })?;
        if b.is_none() && !end && self.cache.clear_count() == clears {
            self.states.insert(sid, (price, true));
        }
        Ok(next)
    }
}

/// What a transition costs to compute, in the budget's units (`rules::BUDGET`),
/// by the size of the state it starts from: that many NFA states are looked at,
/// a class's ranges one by one, and all that each one leads to without a byte.
struct Price {
    /// How much the `n` NFA states that lead to the most lead to, at most.
    reach: Vec<u32>,
    /// What a new state of the DFA takes beside its NFA states.
    state: usize,
    /// The most any transition costs.
    most: u32,
}

impl Price {
    fn new(d: &DFA) -> Price {
        let nfa = d.get_nfa();
        let all = nfa.states().iter().map(|s| 1 + arms(s) + ranges(s));
        let all = all.sum::<usize>();
        let mut work = PRICE_WORK;
        let mut seen = vec![(usize::MAX, StateID::ZERO); nfa.states().len()];
        let mut reach: Vec<u32> = Vec::new();
        for (i, s) in nfa.states().iter().enumerate() {
            // what one byte leads to
            let mut from = |to: StateID| {
                let mut stack = vec![to];
                let mut n = 0;
                while let Some(id) = stack.pop() {
                    n += 1;
                    if seen[id.as_usize()] == (i, to) {
                        continue;
                    }
                    seen[id.as_usize()] = (i, to);
                    let Some(l) = work.checked_sub(1 + arms(nfa.state(id))) else {
                        return all;
                    };
                    work = l;
                    push(nfa.state(id), &mut stack);
                }
                n
            };
            let n = match s {
                State::ByteRange { trans } => from(trans.next),
                State::Sparse(t) => t
                    .transitions
                    .iter()
                    .map(|t| from(t.next))
                    .max()
                    .unwrap_or(0),
                State::Dense(t) => t.transitions.iter().map(|&t| from(t)).max().unwrap_or(0),
                State::Look { next, .. } => from(*next),
                _ => continue,
            };
            reach.push((n + ranges(s)).min(all) as u32);
        }
        reach.sort_unstable_by(|a, b| b.cmp(a));
        let mut sum = 0;
        for n in &mut reach {
            sum = (sum + *n as usize).min(all);
            *n = sum as u32;
        }
        let mut p = Price {
            reach,
            // its transitions, itself twice (Arcs) with its id, and its head
            state: d.byte_classes().alphabet_len().next_power_of_two() * size_of::<LazyStateID>()
                + 2 * size_of::<std::sync::Arc<[u8]>>()
                + size_of::<LazyStateID>()
                + 9,
            most: 0,
        };
        p.most = p.of(usize::MAX);
        p
    }

    /// From a state that added `took` bytes to the cache: its NFA states take a
    /// byte or more each.
    fn of(&self, took: usize) -> u32 {
        let n = took.saturating_sub(self.state).min(self.reach.len());
        let reach = n.checked_sub(1).map_or(0, |i| self.reach[i] as usize);
        (64 + n + 2 * reach) as u32
    }
}

/// The ways on from an NFA state that take no byte.
fn arms(s: &State) -> usize {
    match s {
        State::Union { alternates } => alternates.len(),
        State::BinaryUnion { .. } => 2,
        State::Look { .. } | State::Capture { .. } => 1,
        _ => 0,
    }
}

/// What reading a class takes beside a byte's: a range is half a nanosecond.
fn ranges(s: &State) -> usize {
    match s {
        State::Sparse(t) => t.transitions.len() / 8,
        _ => 0,
    }
}

fn push(s: &State, to: &mut Vec<StateID>) {
    match s {
        State::Union { alternates } => to.extend(alternates.iter()),
        State::BinaryUnion { alt1, alt2 } => to.extend([*alt1, *alt2]),
        State::Look { next, .. } | State::Capture { next, .. } => to.push(*next),
        _ => {}
    }
}

/// regex-syntax draws the pattern with a caret under the problem, over several
/// lines: its last line says what it is.
fn one_line(e: &str) -> String {
    let l = e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(e);
    l.trim().trim_start_matches("error: ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `^` after a `\r` in CRLF mode: not between it and its `\n`.
    #[test]
    fn a_line_that_may_go_on() {
        let find = |p: &str, v: &[u8]| {
            let rx = Rx::new(p).unwrap();
            rx.find(v, true, &mut usize::MAX.clone())
        };
        assert_eq!(find(r"x\r(?mR:^)", b"x\r"), Found::Unread);
        assert_eq!(find(r"x\r\n(?mR:^)", b"x\r\n"), Found::At(3));
        assert_eq!(find(r"x\n(?m:^)", b"x\n"), Found::At(2));
        assert_eq!(find(r"x(?mR:^)", b"x"), Found::No);
    }

    /// The value's end is looked at with more than one byte: any of them may fill
    /// the cache, and what the others start from has another name then.
    #[test]
    fn a_cache_that_fills_at_the_end() {
        let p = r"(?i)\b(?:union|select|insert|update|delete|drop)\b.{0,60}\bfrom\b";
        let rx = Rx::new(p).unwrap();
        let mut x = 88172645463325252u64;
        for i in 0..6_000 {
            let mut v = Vec::new();
            while v.len() < 300 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let words = ["union", "select", " ", "drop", "x", "fro", "\n", "'"];
                v.extend(words[(x >> 40) as usize % words.len()].bytes());
            }
            let fresh = Rx::new(p).unwrap();
            let want = fresh.find(&v, true, &mut usize::MAX.clone());
            assert_eq!(rx.find(&v, true, &mut usize::MAX.clone()), want, "{i}");
        }
        assert!(
            rx.kept
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .cache
                .clear_count()
                > 10
        );
    }

    /// What a transition costs goes by the state it starts from, and by the
    /// classes in it.
    #[test]
    fn a_price_by_the_state() {
        let price = |p: &str| Rx::new(p).unwrap().price;
        let p = price("a[ab]{100}c");
        let (small, large) = (p.of(p.state + 5), p.of(p.state + 90));
        assert!(small > 64 && large > small + 200, "{small} {large}");
        assert!(p.most >= large && p.of(0) == 64);
        // each of these leads to all that follow it
        let q = price("(?:a?){100}c");
        assert!(q.of(q.state + 5) > small + 300);
        let odd: String = (0..128).map(|i| format!("\\x{:02x}", 2 * i + 1)).collect();
        let q = price(&format!("a[{odd}]{{40}}c"));
        assert!(q.of(q.state + 40) > 3 * p.of(p.state + 40));
        // one that nothing is known of has the highest
        let rx = Rx::new("a[ab]{9}c").unwrap();
        let ask = |v: &[u8]| {
            let mut left = 1 << 20;
            rx.find(v, false, &mut left);
            (1 << 20) - left
        };
        ask(b"a");
        rx.kept.lock().unwrap().as_mut().unwrap().states.clear();
        assert!(ask(b"b") >= rx.price.most as usize + 64);
    }

    /// A full cache starts afresh, and its states' names with it: what was noted
    /// of the old ones goes too, or a new one has another's price.
    #[test]
    fn what_is_known_goes_with_the_cache() {
        let rx = Rx::new("a[ab]{100}c").unwrap();
        let mut x = 88172645463325252u64;
        let v: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b"ab"[(x >> 40) as usize % 2]
            })
            .collect();
        let known = || {
            let kept = rx.kept.lock().unwrap();
            let kept = kept.as_ref().unwrap();
            (kept.cache.clear_count(), kept.states.len())
        };
        let (mut before, mut cleared) = ((0, 0), 0);
        for part in v.chunks(150) {
            assert_eq!(rx.find(part, false, &mut usize::MAX.clone()), Found::No);
            let now = known();
            if now.0 != before.0 {
                cleared += 1;
                assert!(before.1 > 300 && now.1 <= 152, "{before:?} {now:?}");
            }
            before = now;
        }
        assert!(cleared > 2, "{cleared}");
    }
}
