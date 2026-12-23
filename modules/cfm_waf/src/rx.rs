//! The `rx` operator: one regular expression, searched in linear time.
//!
//! The syntax is the `regex` crate's, on bytes, without Unicode: `.` is any byte
//! but `\n`, `\w`, `\s`, `\b` and `(?i)` are ASCII's. No backreferences and no
//! look-around.
//!
//! The engine is `regex-automata`, what `regex` itself runs on, used directly
//! because it says what `regex` keeps to itself: the memory a pattern takes, and
//! when its fast matcher gives up. That one is a lazy DFA: it makes a state the
//! first time an input needs it, so an input chosen for it can make a new one
//! with almost every byte. Past [`CACHE`] it gives up, and the slow matcher
//! (every NFA state on every byte) answers, if the request can still pay for
//! it. Otherwise the rule is not reported (`nr=`): a request never costs more
//! than its budget, whatever the pattern.

use std::sync::{Mutex, PoisonError};

use regex_automata::hybrid::{dfa, regex as lazy};
use regex_automata::nfa::thompson::{self, pikevm::PikeVM};
use regex_automata::util::look::Look;
use regex_automata::util::syntax;
use regex_automata::Input;

/// The longest pattern.
pub const MAX_PATTERN: usize = 4096;
/// The most a pattern's NFA may take: about 2 700 states. `(?:…){1000}` of
/// anything passes it.
const NFA: usize = 64 << 10;
/// The most the lazy DFA keeps in one worker, for each of its two directions.
const CACHE: usize = 128 << 10;
/// It gives up when it was emptied this many times and read fewer bytes for a
/// state than this since the last.
const CLEARS: usize = 1;
const BYTES_PER_STATE: usize = 10;
/// The work of making a state, for each byte it takes to keep, and of the slow
/// matcher, for each byte and NFA state, next to reading a byte
/// (`rules::BUDGET`). Measured: up to 16 and 7 ns, where the budget counts on 2.
const MAKE: usize = 8;
const SLOW: usize = 4;

pub struct Rx {
    re: lazy::Regex,
    slow: PikeVM,
    /// NFA states: what the slow matcher may do for one byte
    states: usize,
    /// It looks for the value's end (`$`, `\z`).
    pub at_end: bool,
    /// The lazy DFA's states, made on first use and kept (one per worker: nginx
    /// forks after the file is read, and a worker is one thread).
    cache: Mutex<Option<lazy::Cache>>,
}

/// What a search says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    No,
    /// A match, and where the first starts (None: the slow matcher, which does
    /// not say).
    At(Option<usize>),
    /// The work left does not pay for the answer.
    TooMuch,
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
        let at_end = hir
            .properties()
            .look_set()
            .iter()
            .any(|l| ends.contains(&l.as_repr()));
        let nfa = |reverse| {
            thompson::Config::new()
                .utf8(false)
                .reverse(reverse)
                .nfa_size_limit(Some(NFA))
                .which_captures(thompson::WhichCaptures::None)
        };
        let dfa = dfa::Config::new()
            .cache_capacity(CACHE)
            .minimum_cache_clear_count(Some(CLEARS))
            .minimum_bytes_per_state(Some(BYTES_PER_STATE));
        let why = |e: &dyn std::error::Error| {
            let mut s = e.to_string();
            let mut e = e.source();
            while let Some(x) = e {
                s = format!("{s}: {x}");
                e = x.source();
            }
            one_line(&s)
        };
        let re = lazy::Regex::builder()
            .syntax(syn)
            .thompson(nfa(false))
            .dfa(dfa)
            .build(pattern)
            .map_err(|e| why(&e))?;
        let fwd = re.forward().get_nfa().clone();
        let states = fwd.states().len();
        let slow = PikeVM::new_from_nfa(fwd).map_err(|e| why(&e))?;
        Ok(Rx {
            re,
            slow,
            states,
            at_end,
            cache: Mutex::new(None),
        })
    }

    /// What it may take: the pattern's, once, and its caches', in each worker.
    pub fn memory(&self) -> usize {
        [self.re.forward(), self.re.reverse()]
            .iter()
            .map(|d| d.memory_usage() + d.get_nfa().memory_usage() + CACHE)
            .sum()
    }

    /// The first match in `s`. `left`: the work the request may still cost;
    /// `pay` takes what this search did of it, besides reading `s` once.
    pub fn find(&self, s: &[u8], left: usize, pay: impl FnOnce(usize)) -> Found {
        let mut kept = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let c = kept.get_or_insert_with(|| self.re.create_cache());
        // the bytes of every state made since the cache is there
        let size = |c: &lazy::Cache| {
            let (f, r) = c.as_parts();
            (f.clear_count() + r.clear_count()) * CACHE + f.memory_usage() + r.memory_usage()
        };
        let before = size(c);
        let found = self.re.try_search(c, &Input::new(s));
        let made = size(c).saturating_sub(before).saturating_mul(MAKE);
        if let Ok(m) = found {
            pay(made.min(left));
            return m.map_or(Found::No, |m| Found::At(Some(m.start())));
        }
        // Start afresh: a cache left as it is would give up at once on the
        // next request too, and one sender would slow a rule down for all.
        *kept = None;
        let slow = s.len().saturating_mul(self.states).saturating_mul(SLOW);
        if left < made.saturating_add(slow) {
            pay(made.min(left));
            return Found::TooMuch;
        }
        pay(made + slow);
        match self.slow.is_match(&mut self.slow.create_cache(), s) {
            true => Found::At(None),
            false => Found::No,
        }
    }
}

/// regex-syntax draws the pattern with a caret under the problem, over several
/// lines: its last line says what it is.
fn one_line(e: &str) -> String {
    let l = e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(e);
    l.trim().trim_start_matches("error: ").to_string()
}
