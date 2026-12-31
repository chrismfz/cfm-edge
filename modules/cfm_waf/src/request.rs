//! The rules on a request (`"phase": "request"`), asked by CFM's Lua where its own rules
//! start (NATIVE-WAF-REQUEST.md): on its line and headers, and on as much of its body as
//! the Lua read of it.
//!
//! The Lua gives what its twins read, so both sides read the same bytes; the
//! headers are the request's own, read as the twins read them.
//!
//! A panic would end the worker on any request that can cause it, so here one
//! costs the rule it happened in its answer and nothing more: that rule is not
//! reported, the ones after it still are, and after [`FAULTS`] of them it is not
//! run again in that worker. A panic in what the rules share, before the first of
//! them, costs that request all of them, and counts the same way; one while a value is
//! looked through for several rules ([`crate::gate`]), each rule that needs that value.
//! (It needs a build that unwinds; ngx_cfm's does.) A stack that overflows or memory
//! that runs out still ends the worker.

use std::cell::Cell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU8, Ordering};

use crate::rules::{Ans, Run};
use crate::texts::Texts;
use crate::unanswered::Why;
use crate::{Body, BodyStatus, Hit, Request, RuleSet};

/// The work one request may cost these rules, as [`crate::BUDGET`] counts it: the
/// longest request CFM's edge takes (eight lines of 64 KB) fits, with CFM's rules
/// (`tests/heads.rs`, `the_budget`).
pub const BUDGET: usize = 21 << 20;
/// How many times a rule may panic in one worker: then it is asked no more there, for what it does to every
/// visitor's request is worse than its loss. What all of them share is always asked again: without it there is no
/// rule at all, and a sender who found such a request would switch the WAF off with three of them.
pub const FAULTS: u8 = 3;

/// What the Lua says of a request. `None`: it does not say (an empty value is
/// one).
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked<'a> {
    /// in capitals, as nginx takes no other one (the Lua reads it in any case)
    pub method: &'a [u8],
    /// the decoded path
    pub uri: Option<&'a [u8]>,
    /// the request line's own, as it was sent
    pub raw_uri: Option<&'a [u8]>,
    pub query: Option<&'a [u8]>,
    pub host: Option<&'a [u8]>,
    pub cookie: Option<&'a [u8]>,
    /// the body, as much of it as the Lua read (`None` or empty: the request has none)
    pub body: Option<&'a [u8]>,
    /// how much of it the rules on [`Text::Body`](crate::texts::Text) read: CFM's
    /// `body_budget` of its type
    pub body_budget: usize,
    /// The caller asks about the body in a second call, and gives none in this one.
    pub body_deferred: bool,
    /// The caller read none of the body, and will not.
    pub body_unread: bool,
    /// The request said no length of a body, and the caller read none (there may be none).
    pub body_unmeasured: bool,
    /// how much of a body the caller reads at most: CFM's `waf_body_max_len`; 0: that as
    /// it ships
    pub body_read: usize,
    /// the client's address and that of the connection, as the Lua has them
    pub client: Option<&'a [u8]>,
    pub peer: Option<&'a [u8]>,
    /// The client's address is one of the proxies the edge trusts.
    pub proxy: bool,
    /// `$cfm_body_facts`, if the Lua got one
    pub facts: Option<&'a [u8]>,
    /// The body of a request whose method the rules read none of ([`Asked::apart`]): only
    /// the check `other_method` knows that it is there.
    pub other_body: Option<&'a [u8]>,
    /// and what cfm_body says of that
    pub other_facts: Option<&'a [u8]>,
    /// every request header line in order, names as sent
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

impl<'a> Asked<'a> {
    /// With the body of a method that has none as a rule put aside: the rules on a request read a body
    /// next to the query whatever the method, and were never asked with one here.
    pub fn apart(self) -> Asked<'a> {
        let usual = [&b"post"[..], b"put", b"patch"].iter().any(|m| self.method.eq_ignore_ascii_case(m));
        match usual {
            true => self,
            false => Asked { other_body: self.body, other_facts: self.facts, body: None, facts: None, ..self },
        }
    }

    /// The body of a request that is no POST, wherever it stands; None: there is none.
    pub fn not_posted(&self) -> Option<&'a [u8]> {
        let body = [self.body, self.other_body].into_iter().flatten().find(|b| !b.is_empty());
        body.filter(|_| !self.method.eq_ignore_ascii_case(b"post"))
    }

    /// The same request, as if that were a POST's: what [`crate::judge`]'s rule 448 asks about.
    pub fn as_post(&self) -> Option<Asked<'a>> {
        let body = self.not_posted()?;
        Some(Asked { method: b"POST", body: Some(body), facts: self.facts.or(self.other_facts), other_body: None, other_facts: None, body_unread: false, body_unmeasured: false, ..*self })
    }
}

/// Not a rule's id: what every rule needs, before the first of them.
pub const SHARED: u32 = 0;

#[derive(Debug, Default)]
pub struct Answer {
    /// one a rule at most
    pub hits: Vec<Hit>,
    /// The rules that could not say: the budget was spent, or they panicked.
    pub unread: Vec<u32>,
    /// Those that panicked on this request ([`SHARED`]: what they share did), and
    /// whether that was their last time.
    pub faults: Vec<(u32, bool)>,
}

/// How many times each rule panicked in this worker, and last what they share.
#[derive(Default)]
pub(crate) struct Dropped(Vec<AtomicU8>);

impl Dropped {
    pub(crate) fn new(rules: usize) -> Dropped {
        Dropped((0..=rules).map(|_| AtomicU8::new(0)).collect())
    }

    pub(crate) fn is(&self, rule: usize) -> bool {
        self.0[rule].load(Ordering::Relaxed) >= FAULTS
    }

    fn fault(&self, rule: usize) -> bool {
        let more = |n: u8| Some(n.saturating_add(1));
        let _ = self.0[rule].fetch_update(Ordering::Relaxed, Ordering::Relaxed, more);
        self.is(rule)
    }
}

impl RuleSet {
    /// What the rules of `phase: request` say of one.
    pub fn ask(&self, q: &Asked) -> Answer {
        self.ask_within(q, BUDGET)
    }

    /// [`Self::ask`] with a budget of the caller's.
    pub fn ask_within(&self, q: &Asked, budget: usize) -> Answer {
        self.answer(q, budget, true)
    }

    /// [`Self::ask`] with every rule asked, whatever the request ([`crate::gate`]): the same
    /// hits, and slower. For the tests.
    pub fn ask_each(&self, q: &Asked, budget: usize) -> Answer {
        self.answer(q, budget, false)
    }

    /// The rules [`Self::ask`] runs on it, and with them what a request costs. For the tests.
    pub fn runs(&self, q: &Asked) -> Vec<u32> {
        let texts = Texts::default();
        let seen = self.gates.look(q, &texts);
        let runs = |i: &usize| self.gates.legs(*i, &seen) != 0;
        (0..self.request.len()).filter(runs).map(|i| self.request[i].id).collect()
    }

    fn answer(&self, q: &Asked, budget: usize, gated: bool) -> Answer {
        let mut out = Answer::default();
        if self.request.is_empty() {
            return out; // a file that did not load has no counters either
        }
        let req = Request {
            method: q.method,
            headers: q.headers,
            raw: &[],
            body_len: 0,
            body: Body::Unread,
            body_status: BodyStatus::Unread,
            whole: None,
        };
        let texts = Texts::default();
        let shared = self.request.len();
        let seen = catch_unwind(AssertUnwindSafe(|| {
            (self.seen(q.method, q.headers), gated.then(|| self.gates.look(q, &texts)))
        }));
        let Ok((seen, gate)) = seen else {
            // the first few are said
            if !self.dropped.is(shared) {
                self.dropped.fault(shared);
                out.faults.push((SHARED, false));
            }
            out.unread.extend(self.request.iter().map(|r| r.id));
            self.unsaid(&mut out, true);
            return out;
        };
        let run = Run::asked(self, q, &req, &texts, budget);
        let at = Cell::new(0);
        // once around, and once more for each rule that panics
        while at.get() < self.request.len() {
            let all = AssertUnwindSafe(|| {
                self.ask_from(&seen, &run, gate.as_ref(), &at, |r, a| match a {
                    Ans::No => {}
                    Ans::Unread => out.unread.push(r.id),
                    Ans::Hit(h) => out.hits.push(h),
                })
            });
            if catch_unwind(all).is_err() {
                let r = &self.request[at.get()];
                r.forget();
                out.unread.push(r.id);
                out.faults.push((r.id, self.dropped.fault(at.get())));
                at.set(at.get() + 1);
            }
        }
        self.unsaid(&mut out, false);
        out
    }

    /// The hit on the rules that could not say ([`crate::unanswered`]); `all`: what they share panicked.
    fn unsaid(&self, out: &mut Answer, all: bool) {
        let Some(u) = self.unanswered.as_ref().filter(|_| !out.unread.is_empty()) else {
            return;
        };
        let faulted = |id: u32| out.faults.iter().any(|(f, _)| *f == id);
        let mut why = Why::default();
        if all {
            why.fault = out.unread.clone();
        } else {
            for (i, r) in self.request.iter().enumerate().filter(|(_, r)| out.unread.contains(&r.id)) {
                if faulted(r.id) {
                    why.fault.push(r.id);
                } else if !self.dropped.is(i) {
                    why.budget.push(r.id);
                }
            }
        }
        out.hits.extend(u.hit(&why));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panic in what the rules share costs that request all of them, blames none, and costs no
    /// other request any, however many come. Three of them are said.
    #[test]
    fn a_shared_fault() {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |i| {
            if !i.to_string().contains("on purpose") {
                hook(i)
            }
        }));
        let rule = |id| {
            format!(r#"{{"id": {id}, "tag": "T", "phase": "request", "where": [{{"t": "uri"}}], "match": [{{"op": "pm", "v": "x"}}]}}"#)
        };
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{},{}]}}"#, rule(1), rule(2)).as_bytes());
        let ask = |method| {
            let a = s.ask(&Asked { method, uri: Some(b"/x"), ..Asked::default() });
            (a.hits.len(), a.unread, a.faults)
        };
        assert_eq!(ask(b"GET"), (2, vec![], vec![]));
        for _ in 0..FAULTS {
            assert_eq!(ask(b"FAULT"), (0, vec![1, 2], vec![(SHARED, false)]));
            assert_eq!(ask(b"GET"), (2, vec![], vec![]));
        }
        for _ in 0..300 {
            assert_eq!(ask(b"FAULT"), (0, vec![1, 2], vec![]));
        }
        assert_eq!(ask(b"GET"), (2, vec![], vec![]));
        assert!((0..300).all(|_| s.dropped.fault(0) || s.dropped.0[0].load(Ordering::Relaxed) < FAULTS));
        assert!(s.dropped.is(0), "it does not come round to 0");
        // and it is one hit of the rule on what was not said, each time
        let last = r#"{"id": 614, "phase": "unanswered", "mode": "block"}"#;
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}, {last}]}}"#, rule(1)).as_bytes());
        let tags = |method| -> Vec<String> {
            let a = s.ask(&Asked { method, uri: Some(b"/"), ..Asked::default() });
            a.hits.into_iter().map(|h| h.tag).collect()
        };
        for _ in 0..FAULTS + 2 {
            assert_eq!(tags(b"FAULT"), ["FAULT"]);
        }
        assert!(tags(b"GET").is_empty());
    }
}
