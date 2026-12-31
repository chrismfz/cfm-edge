//! What is done with the hits of a request (cfm_waf's judge.rs, NATIVE-WAF-DECIDE.md): CFM's Lua asks
//! `cfm_waf_decide_v1` (below) and does what it says. `cfm_waf_judge_v1` is for the CFM before
//! that, whose Lua decided by itself and compared.
//!
//! ```c
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t flags;        /* 1: the site's owner switched the WAF off: named vulnerabilities
//!                               and webshells only; 2: the host is one of a panel's proxy
//!                               subdomains; 4: ... its web disk; 8: the last cfm_waf_request_v1
//!                               was the second question, with more of the body */
//!     cfm_waf_str_t line;    /* the hits on the body, as $cfm_waf_hits or cfm_waf_body_v1 says
//!                               them; NULL: none */
//!     const uint32_t *skip;  /* the rules that the vhost excludes */
//!     size_t skips;
//!     uint32_t over;         /* the client is over the limit of a rule that counts, as the caller
//!                               counted: 1: 501, 2: 502, 4: 512. Nothing is counted here */
//!     uint32_t reserved;     /* 0 */
//! } cfm_waf_judge_t;
//! typedef struct { uint32_t id, action, ttl, reserved; cfm_waf_str_t reason; } cfm_waf_ruling_t;
//!                            /* action: 1 logonly, 2 challenge, 3 challenge_v2,
//!                               4 challenge_click, 5 block */
//! typedef struct { uint32_t id, reserved; cfm_waf_str_t text; } cfm_waf_note_t;
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t hits, notes;
//!     uint32_t head;         /* which hit heads the verdict, from 1; 0: there is none */
//!     uint32_t asked;        /* whose count the verdict needed, as in `over`; 8: more of the body */
//!     uint32_t reserved;
//!     const cfm_waf_ruling_t *hit;  /* in the order they were found */
//!     const cfm_waf_note_t *note;   /* what is to be logged of a rule */
//! } cfm_waf_verdict_t;
//! int cfm_waf_judge_v1(void *r, const cfm_waf_request_t *in, const cfm_waf_judge_t *how,
//!                      cfm_waf_verdict_t *out);
//! ```
//!
//! To be called after `cfm_waf_request_v1` for the same request, with nothing asked in between: it
//! judges the hits of that answer. 0: `out` is written, its memory this worker's and good until the
//! next call. Less: there is no verdict: -1 no rules, -2 not a call this engine knows, -3 the last
//! question was about another request, -4 it panicked (a line at crit says so), -5 `line` is none that
//! this engine writes for these rules: never taken for a body without a hit.
//!
//! `cfm_waf_decide_v1` (engine 21) is the whole of it in one call: it asks the rules on the request, as
//! `cfm_waf_request_v1` does, counts what is to be counted, looks at more of the body where the verdict
//! needs it, and decides. Nothing is asked before it.
//!
//! ```c
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t flags;        /* 1, 2, 4: as above */
//!     cfm_waf_str_t line;    /* the three as above */
//!     const uint32_t *skip;
//!     size_t skips;
//!     cfm_waf_str_t count_as; /* whom a login is counted to: the client's address, or its network; empty:
//!                               nobody, and nobody is over a limit */
//!     size_t wide;           /* how much of the body the second look reads; 0: there is none */
//!     uint32_t after_challenge, after_high_risk; /* what becomes of a challenge of a client who has solved
//!                               one, of any and of a high-risk family: 1 logonly, 5 block */
//! } cfm_waf_decide_t;
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t hits, notes, silents;
//!     uint32_t head;         /* as above */
//!     uint32_t cleared, cleared_head, turned; /* the action and the headline for a client who has solved a
//!                               challenge; turned: it was a challenge */
//!     uint32_t uncounted;    /* 1, 2, 4 as in `over` above: this login could not be counted */
//!     uint32_t failed;       /* 1: the judge panicked, and this is the strongest action of the hits, as one of
//!                               rule 614's (`WAF_UNREAD:JUDGE`), whatever that rule's own mode is; or the rules
//!                               could not even be asked, and this is rule 614's own hit (`WAF_UNREAD:ENGINE`,
//!                               engine 22) */
//!     const cfm_waf_ruling_t *hit;
//!     const cfm_waf_note_t *note;
//!     const uint32_t *silent; /* the rules that could not say, for a reason that is not the request's */
//! } cfm_waf_decision_t;
//! int cfm_waf_decide_v1(void *r, const cfm_waf_request_t *in, const cfm_waf_decide_t *how,
//!                       cfm_waf_decision_t *out);
//! ```
//!
//! What it returns is as above, but for -3 and, since engine 22, -4, which it never says.
//!
//! Since engine 23 the caller gives the body of any request it read, whatever its method. That of a method other
//! than POST, PUT and PATCH goes to no rule but 448, which asks the others about it as if it were a POST's and
//! says which would have hit, for the log.
//!
//! What a node sets for itself (engine 22), a worker is told before its first request; it stays until the
//! worker ends:
//!
//! ```c
//! int cfm_waf_node_v1(const unsigned char *name, size_t name_len,
//!                     const unsigned char *value, size_t value_len);
//! ```
//!
//! `name`: a rule's number, whose `value` is its mode, or a setting by CFM's name for it (cfm_waf's
//! `Node::set`). 1: taken; 0: none that this engine knows, or no value for it.

use core::ffi::{c_int, c_void};
use std::cell::RefCell;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use cfm_waf::judge::{After, Case, Cleared, Host, Line, Mode, Names, Node, Verdict};
use cfm_waf::{Answer, Asked, Hit, RuleSet, files};
use ngx::ffi::ngx_http_request_t;

use crate::waf::WORKER_SET;
use crate::waf_body::read_as_post;
use crate::waf_rate::cfm_waf_rate_v1;
use crate::waf_request::{BAD_CALL, In, NO_RULES, Str, asked, faults, file_name, panicked, with_answers};

const NOT_ASKED: c_int = -3;
const NO_LINE: c_int = -5;

#[repr(C)]
pub struct How {
    size: u32,
    flags: u32,
    line: Str,
    skip: *const u32,
    skips: usize,
    over: u32,
    reserved: u32,
}

const CRITICAL_ONLY: u32 = 1;
const PANEL: u32 = 2;
const WEB_DISK: u32 = 4;
const ASKED_TWICE: u32 = 8;
/// In `asked`, next to the rules that count.
const MORE: u32 = 8;
/// More excludes than there can be rules: not a call of ours.
const MAX_SKIPS: usize = 4096;

#[repr(C)]
pub struct Ruling {
    id: u32,
    action: u32,
    ttl: u32,
    reserved: u32,
    reason: Str,
}

#[repr(C)]
pub struct Note {
    id: u32,
    reserved: u32,
    text: Str,
}

#[repr(C)]
pub struct Out {
    size: u32,
    hits: u32,
    notes: u32,
    head: u32,
    asked: u32,
    reserved: u32,
    hit: *const Ruling,
    note: *const Note,
}

/// What the last verdict's pointers point to.
#[derive(Default)]
struct Held {
    verdict: Verdict,
    hits: Vec<Ruling>,
    notes: Vec<Note>,
    silent: Vec<u32>,
}

impl Held {
    fn hold(&mut self, verdict: Verdict) {
        self.verdict = verdict;
        self.hits.clear();
        self.hits.extend(self.verdict.hits.iter().map(|x| Ruling {
            id: x.id,
            action: x.action as u32,
            ttl: x.ttl,
            reserved: 0,
            reason: Str::of(&x.reason),
        }));
        self.notes.clear();
        self.notes.extend(self.verdict.evidence.iter().map(|(id, text)| Note { id: *id, reserved: 0, text: Str::of(text) }));
    }
}

thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
    static NODE: RefCell<Rc<Node>> = RefCell::default();
}

/// See the module's text.
///
/// # Safety
/// Each pointer has as many bytes behind it as its length says. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_node_v1(name: *const u8, name_len: usize, value: *const u8, value_len: usize) -> c_int {
    if name.is_null() || (value.is_null() && value_len > 0) {
        return 0;
    }
    // SAFETY: as above
    let of = |p: *const u8, n: usize| match n {
        0 => Ok(""),
        n => std::str::from_utf8(unsafe { core::slice::from_raw_parts(p, n) }),
    };
    let (Ok(name), Ok(value)) = (of(name, name_len), of(value, value_len)) else {
        return 0;
    };
    NODE.with_borrow_mut(|n| Rc::make_mut(n).set(name, value)).into()
}

fn listed(skip: *const u32, n: usize) -> bool {
    n == 0 || (n <= MAX_SKIPS && !skip.is_null())
}

/// # Safety
/// `skip` points to `n` of them, or `n` is 0.
unsafe fn ids(skip: *const u32, n: usize) -> HashSet<u32> {
    match n {
        0 => HashSet::new(),
        // SAFETY: as above
        n => unsafe { core::slice::from_raw_parts(skip, n) }.iter().copied().collect(),
    }
}

/// A rule that counts, as the caller is told of it.
fn bit(id: u32) -> u32 {
    match id {
        501 => 1,
        502 => 2,
        512 => 4,
        _ => 0,
    }
}

/// The questions on the way, answered from what the caller knows already.
struct Caller<'a, 'q> {
    q: &'a Asked<'q>,
    over: u32,
    asked: u32,
    wider: &'a [Hit],
}

impl Host for Caller<'_, '_> {
    fn over(&mut self, id: u32, _: &str) -> bool {
        self.asked |= bit(id);
        self.over & bit(id) != 0
    }

    fn wider(&mut self) -> Vec<Hit> {
        self.asked |= MORE;
        self.wider.to_vec()
    }

    // the CFM that asks this way gives no body of such a method
    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>) {
        Default::default()
    }

    fn file_name(&mut self, id: u32, at: usize) -> Option<Vec<u8>> {
        file_name(self.q, id, at)
    }

    fn wordpress_media(&mut self) -> bool {
        files::wordpress_media(self.q)
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for; `input`, `how` and `out` point to their
/// structs, and what these point to is there, for the length of the call. To be called in a
/// worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_judge_v1(r: *mut c_void, input: *const In, how: *const How, out: *mut Out) -> c_int {
    let set = WORKER_SET.load(Ordering::Relaxed);
    if set.is_null() {
        return NO_RULES;
    }
    if r.is_null() || input.is_null() || how.is_null() || out.is_null() {
        return BAD_CALL;
    }
    let r = r as *mut ngx_http_request_t;
    // SAFETY: the worker's set lives with its cycle; the rest is the caller's word. Each `size`
    // is read before anything behind it
    unsafe {
        let set = &*set;
        if ((*out).size as usize) < size_of::<Out>() || ((*how).size as usize) < size_of::<How>() || !In::whole(input) {
            return BAD_CALL;
        }
        let how = &*how;
        if !listed(how.skip, how.skips) {
            return BAD_CALL;
        }
        let skip = ids(how.skip, how.skips);
        let line = match how.line.get().map(|l| Line::read(l, &set.set_id())) {
            None => Line::default(),
            Some(Some(l)) => l,
            Some(None) => return NO_LINE,
        };
        let node = NODE.with_borrow(Rc::clone);
        let said = catch_unwind(AssertUnwindSafe(|| {
            with_answers(r, how.flags & ASKED_TWICE != 0, |hits, unread, wider| {
                asked(r, input, |q| {
                    let mut caller = Caller { q, over: how.over, asked: 0, wider };
                    let case = Case {
                        asked: q,
                        names: Names { panel: how.flags & PANEL != 0, webdisk: how.flags & WEB_DISK != 0 },
                        request: hits,
                        request_nr: unread,
                        body: &line.hits,
                        body_nr: &line.nr,
                        skip: &skip,
                        critical_only: how.flags & CRITICAL_ONLY != 0,
                        node: &node,
                    };
                    (set.judge.judge(&case, &mut caller), caller.asked)
                })
            })
        }));
        let (verdict, asked) = match said {
            Ok(Some(v)) => v,
            Ok(None) => return NOT_ASKED,
            Err(_) => return panicked(r, "the verdict"),
        };
        HELD.with_borrow_mut(|h| {
            h.hold(verdict);
            (*out).hits = h.hits.len() as u32;
            (*out).notes = h.notes.len() as u32;
            (*out).head = h.verdict.head.map_or(0, |i| i as u32 + 1);
            (*out).asked = asked;
            (*out).hit = h.hits.as_ptr();
            (*out).note = h.notes.as_ptr();
        });
        0
    }
}

#[repr(C)]
pub struct Decide {
    size: u32,
    flags: u32,
    line: Str,
    skip: *const u32,
    skips: usize,
    count_as: Str,
    wide: usize,
    after_challenge: u32,
    after_high_risk: u32,
}

#[repr(C)]
pub struct Decision {
    size: u32,
    hits: u32,
    notes: u32,
    silents: u32,
    head: u32,
    cleared: u32,
    cleared_head: u32,
    turned: u32,
    uncounted: u32,
    failed: u32,
    hit: *const Ruling,
    note: *const Note,
    silent: *const u32,
}

/// How often the judge fell over in this worker, and how many times that is a line of its own.
static FELL: AtomicU32 = AtomicU32::new(0);
const FELL_SAID: u32 = 3;

/// The questions on the way, answered here.
struct Engine<'a, 'q> {
    /// a live request
    r: *mut ngx_http_request_t,
    set: &'static RuleSet,
    q: &'a Asked<'q>,
    node: &'a Node,
    count_as: &'a [u8],
    wide: usize,
    uncounted: u32,
    /// the second looks, for the lines of what panicked in them
    second: Vec<Answer>,
}

impl Host for Engine<'_, '_> {
    fn over(&mut self, id: u32, kind: &str) -> bool {
        let Some((window, limit)) = self.node.limit(id).filter(|_| !self.count_as.is_empty()) else {
            return false;
        };
        let (kind, client) = (kind.as_bytes(), self.count_as);
        // SAFETY: the bytes of two slices, in a worker's own thread
        let n = unsafe { cfm_waf_rate_v1(id, kind.as_ptr(), kind.len(), client.as_ptr(), client.len(), window * 1000) };
        if n < 1 {
            self.uncounted |= bit(id);
        }
        // the first only opens the window
        n > 1 && n as u32 >= limit
    }

    fn wider(&mut self) -> Vec<Hit> {
        let there = self.q.body.map_or(0, <[u8]>::len).min(self.wide);
        if self.q.body_budget >= there {
            return Vec::new();
        }
        let a = self.set.ask(&Asked { body_budget: self.wide, ..*self.q });
        let hits = a.hits.clone();
        self.second.push(a);
        hits
    }

    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>) {
        let Some(q) = self.q.as_post() else {
            return Default::default();
        };
        let a = self.set.ask(&q);
        let hits = a.hits.clone();
        self.second.push(a);
        // The rules on a body need the whole of it: CFM keeps the first of a longer one. It is only for
        // the log, so what panics here costs the verdict nothing.
        let (body, most) = (q.body.unwrap_or_default(), if q.body_read == 0 { 32_768 } else { q.body_read });
        if body.len() >= most {
            return (hits, Vec::new());
        }
        // SAFETY: a live request, in its worker's own thread
        let line = catch_unwind(AssertUnwindSafe(|| unsafe { read_as_post(self.r, self.set, body) }));
        let of_body = line.unwrap_or_else(|_| {
            // SAFETY: as above
            unsafe { panicked(self.r, "a body that no POST sent") };
            None
        });
        (hits, of_body.and_then(|l| Line::read(&l, &self.set.set_id())).unwrap_or_default().hits)
    }

    fn file_name(&mut self, id: u32, at: usize) -> Option<Vec<u8>> {
        file_name(self.q, id, at)
    }

    fn wordpress_media(&mut self) -> bool {
        files::wordpress_media(self.q)
    }
}

struct Said {
    verdict: Verdict,
    cleared: Option<Cleared>,
    silent: Vec<u32>,
    uncounted: u32,
    failed: bool,
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_waf_judge_v1`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_decide_v1(r: *mut c_void, input: *const In, how: *const Decide, out: *mut Decision) -> c_int {
    let set = WORKER_SET.load(Ordering::Relaxed);
    if set.is_null() {
        return NO_RULES;
    }
    if r.is_null() || input.is_null() || how.is_null() || out.is_null() {
        return BAD_CALL;
    }
    let r = r as *mut ngx_http_request_t;
    // SAFETY: as in cfm_waf_judge_v1
    unsafe {
        let set = &*set;
        if ((*out).size as usize) < size_of::<Decision>() || ((*how).size as usize) < size_of::<Decide>() || !In::whole(input) {
            return BAD_CALL;
        }
        let how = &*how;
        let after = |n: u32| [Mode::Logonly, Mode::Block].into_iter().find(|m| *m as u32 == n);
        let (Some(challenge), Some(high_risk)) = (after(how.after_challenge), after(how.after_high_risk)) else {
            return BAD_CALL;
        };
        if !listed(how.skip, how.skips) {
            return BAD_CALL;
        }
        let line = match how.line.get().map(|l| Line::read(l, &set.set_id())) {
            None => Line::default(),
            Some(Some(l)) => l,
            Some(None) => return NO_LINE,
        };
        let node = NODE.with_borrow(Rc::clone);
        let said = catch_unwind(AssertUnwindSafe(|| {
            asked(r, input, |q| {
                // the body of a DELETE or a GET is rule 448's alone
                let q = &q.apart();
                let nothing = Line::default();
                let line = if q.other_body.is_some_and(|b| !b.is_empty()) { &nothing } else { &line };
                let a = set.ask(q);
                faults(r, &a);
                let case = Case {
                    asked: q,
                    names: Names { panel: how.flags & PANEL != 0, webdisk: how.flags & WEB_DISK != 0 },
                    request: &a.hits,
                    request_nr: &a.unread,
                    body: &line.hits,
                    body_nr: &line.nr,
                    skip: &ids(how.skip, how.skips),
                    critical_only: how.flags & CRITICAL_ONLY != 0,
                    node: &node,
                };
                let count_as = how.count_as.get().unwrap_or_default();
                let mut host = Engine { r, set, q, node: &node, count_as, wide: how.wide, uncounted: 0, second: Vec::new() };
                let judged = catch_unwind(AssertUnwindSafe(|| set.judge.judge(&case, &mut host)));
                host.second.iter().for_each(|a| faults(r, a));
                let after = After { challenge, high_risk };
                let failed = judged.is_err();
                let (verdict, cleared) = match judged {
                    Ok(v) => {
                        let cleared = set.judge.cleared(&v, after);
                        (v, cleared)
                    }
                    Err(_) => {
                        // a sender may ask for it again and again: the count of CFM's Lua goes on
                        if FELL.fetch_add(1, Ordering::Relaxed) < FELL_SAID {
                            panicked(r, "the verdict");
                        }
                        set.judge.strongest(&case, after)
                    }
                };
                let named = |hits: &[Hit], of_body: bool| {
                    let h = hits.iter().find(|h| h.id == 614 && !h.past)?;
                    Some(match of_body {
                        true => (h.key.clone().unwrap_or_default(), h.offset),
                        false => (h.value.clone(), h.number as usize),
                    })
                };
                let mut silent = Vec::new();
                // of a body only where the rules on one act: a POST's
                let posted = q.method.eq_ignore_ascii_case(b"post") && q.body.is_some_and(|b| !b.is_empty());
                let body_nr = if posted { &line.nr[..] } else { &[] };
                for (nr, named) in [(&a.unread[..], named(&a.hits, false)), (body_nr, named(&line.hits, true))] {
                    silent.extend(set.judge.silent(nr, named.as_ref().map(|(l, n)| (&l[..], *n))));
                }
                Said { verdict, cleared, silent, uncounted: host.uncounted, failed }
            })
        }));
        let said = said.unwrap_or_else(|_| {
            if FELL.fetch_add(1, Ordering::Relaxed) < FELL_SAID {
                panicked(r, "the request's verdict");
            }
            let (verdict, cleared) = set.judge.nothing_said(&node, &ids(how.skip, how.skips), After { challenge, high_risk });
            Said { verdict, cleared, silent: Vec::new(), uncounted: 0, failed: true }
        });
        HELD.with_borrow_mut(|h| {
            h.hold(said.verdict);
            h.silent = said.silent;
            let o = &mut *out;
            o.hits = h.hits.len() as u32;
            o.notes = h.notes.len() as u32;
            o.silents = h.silent.len() as u32;
            o.head = h.verdict.head.map_or(0, |i| i as u32 + 1);
            o.cleared = said.cleared.map_or(0, |c| c.action as u32);
            o.cleared_head = said.cleared.map_or(0, |c| c.head as u32 + 1);
            o.turned = said.cleared.is_some_and(|c| c.converted).into();
            o.uncounted = said.uncounted;
            o.failed = said.failed.into();
            o.hit = h.hits.as_ptr();
            o.note = h.notes.as_ptr();
            o.silent = h.silent.as_ptr();
        });
        0
    }
}
