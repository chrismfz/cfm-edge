//! The `rx` operator: one regular expression, searched in linear time.
//!
//! The syntax is the `regex` crate's, on bytes, without Unicode: `.` is any byte
//! but `\n`, `\w`, `\s`, `\b` and `(?i)` are ASCII's. No backreferences and no
//! look-around.
//!
//! The engine is the lazy DFA of `regex-automata`, which `regex` itself runs on.
//! It computes a transition the first time an input needs it and keeps it, so an
//! ordinary value costs a table lookup a byte, and one chosen against the
//! pattern can need a new transition for every byte. Those are the work a
//! sender decides, so the search here is our own walk over that DFA, which pays
//! for each one as it is computed and stops when the request can pay no more.
//! `regex` has no such limit, and does not say what a pattern takes in memory.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use regex_automata::hybrid::{dfa, regex as lazy, LazyStateID};
use regex_automata::nfa::thompson;
use regex_automata::util::look::Look;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input};

/// The longest pattern.
pub const MAX_PATTERN: usize = 4096;
/// The most a pattern's NFA may take: about 2 700 states. `(?:…){1000}` of
/// anything passes it.
const NFA: usize = 64 << 10;
/// The most the DFA keeps in one worker, for each of its two directions: full,
/// it starts afresh and goes on.
const CACHE: usize = 128 << 10;
/// The most transitions remembered in [`Side::seen`], and what they take.
const SEEN: usize = 1792;
const SEEN_BYTES: usize = 32 << 10;

pub struct Rx {
    re: lazy::Regex,
    /// What computing one transition costs, forward and in reverse, in the
    /// budget's units (`rules::BUDGET`)
    price: [usize; 2],
    /// It looks for the value's end (`$`, `\z`).
    pub at_end: bool,
    /// It looks at the byte behind a match (`\b`, `\B`).
    at_next: bool,
    /// What each direction computed so far, made on first use (one per worker:
    /// nginx forks after the file is read, and a worker is one thread).
    kept: Mutex<Option<[Side; 2]>>,
}

struct Side {
    cache: dfa::Cache,
    /// The transitions computed from a match state or at the value's end: the
    /// DFA does not say of those whether it had them.
    seen: HashSet<(LazyStateID, u16)>,
}

/// What a search says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    No,
    /// A match, and where the one that ends first starts (None: that was too
    /// much to look for).
    At(Option<usize>),
    /// The work left does not pay for the answer, or the byte behind `s` decides
    /// it.
    Unread,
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
            .nfa_size_limit(Some(NFA))
            .which_captures(thompson::WhichCaptures::None);
        let re = lazy::Regex::builder()
            .syntax(syn)
            .thompson(nfa)
            .dfa(dfa::Config::new().cache_capacity(CACHE))
            .build(pattern)
            .map_err(|e| {
                let (mut s, mut e) = (e.to_string(), std::error::Error::source(&e));
                while let Some(x) = e {
                    s = format!("{s}: {x}");
                    e = x.source();
                }
                one_line(&s)
            })?;
        // at worst every NFA state is looked at
        let price = [re.forward(), re.reverse()].map(|d| 128 + d.get_nfa().memory_usage() / 16);
        Ok(Rx {
            re,
            price,
            at_end,
            at_next,
            kept: Mutex::new(None),
        })
    }

    /// What it may take: the pattern's, once, and what it keeps in each worker.
    pub fn memory(&self) -> usize {
        [self.re.forward(), self.re.reverse()]
            .iter()
            .map(|d| d.memory_usage() + d.get_nfa().memory_usage() + CACHE + SEEN_BYTES)
            .sum()
    }

    /// Whether `s` holds a match, and where. `more`: more bytes follow it.
    /// `left`: the work it may do besides reading `s` once each way; what it
    /// did is taken off.
    pub fn find(&self, s: &[u8], more: bool, left: &mut usize) -> Found {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let [fwd, rev] = kept.get_or_insert_with(|| {
            [self.re.forward(), self.re.reverse()].map(|d| Side {
                cache: d.create_cache(),
                seen: HashSet::new(),
            })
        });
        let end = match self.end(s, fwd, left) {
            Ok(Some(end)) if end == s.len() && more && self.at_next => return Found::Unread,
            Ok(Some(end)) => end,
            Ok(None) => return Found::No,
            Err(TooMuch) => return Found::Unread,
        };
        Found::At(self.start(&s[..end], s, rev, left).unwrap_or(None))
    }

    /// Where the match that ends first ends. A state says "match" one byte
    /// late, so that it can look ahead.
    fn end(&self, s: &[u8], side: &mut Side, left: &mut usize) -> Result<Option<usize>, TooMuch> {
        let d = self.re.forward();
        let start = d.start_state_forward(&mut side.cache, &Input::new(s));
        let mut sid = start.map_err(|_| TooMuch)?;
        for (i, b) in s.iter().map(|&b| Some(b)).chain([None]).enumerate() {
            if sid.is_dead() {
                break;
            }
            sid = side.next(d, sid, b, self.price[0], left)?;
            if sid.is_match() {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    /// Where the longest match that ends with `m`, the start of `s`, starts.
    fn start(
        &self,
        m: &[u8],
        s: &[u8],
        side: &mut Side,
        left: &mut usize,
    ) -> Result<Option<usize>, TooMuch> {
        let d = self.re.reverse();
        let input = Input::new(s).range(..m.len()).anchored(Anchored::Yes);
        let start = d.start_state_reverse(&mut side.cache, &input);
        let mut sid = start.map_err(|_| TooMuch)?;
        let mut found = None;
        for (i, b) in m.iter().rev().map(|&b| Some(b)).chain([None]).enumerate() {
            if sid.is_dead() {
                break;
            }
            sid = side.next(d, sid, b, self.price[1], left)?;
            if sid.is_match() {
                found = Some(m.len() - i);
            }
        }
        Ok(found)
    }
}

struct TooMuch;

impl Side {
    /// The state after `b` (None: the value's end), paid for when it is not
    /// there yet.
    #[inline(always)]
    fn next(
        &mut self,
        d: &dfa::DFA,
        sid: LazyStateID,
        b: Option<u8>,
        price: usize,
        left: &mut usize,
    ) -> Result<LazyStateID, TooMuch> {
        if let (Some(b), false) = (b, sid.is_tagged()) {
            let next = d.next_state_untagged(&self.cache, sid, b);
            if !next.is_unknown() {
                return Ok(next);
            }
        }
        self.compute(d, sid, b, price, left)
    }

    #[inline(never)]
    fn compute(
        &mut self,
        d: &dfa::DFA,
        sid: LazyStateID,
        b: Option<u8>,
        price: usize,
        left: &mut usize,
    ) -> Result<LazyStateID, TooMuch> {
        let key = (sid, b.map_or(256, |b| u16::from(d.byte_classes().get(b))));
        let asked = b.is_none() || sid.is_tagged();
        if !(asked && self.seen.contains(&key)) {
            *left = left.checked_sub(price).ok_or(TooMuch)?;
        }
        let clears = self.cache.clear_count();
        let next = match b {
            Some(b) => d.next_state(&mut self.cache, sid, b),
            None => d.next_eoi_state(&mut self.cache, sid),
        };
        if self.cache.clear_count() != clears || self.seen.len() == SEEN {
            // the states have other names now
            self.seen.clear();
        } else if asked {
            self.seen.insert(key);
        }
        next.map_err(|_| TooMuch)
    }
}

/// regex-syntax draws the pattern with a caret under the problem, over several
/// lines: its last line says what it is.
fn one_line(e: &str) -> String {
    let l = e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(e);
    l.trim().trim_start_matches("error: ").to_string()
}
