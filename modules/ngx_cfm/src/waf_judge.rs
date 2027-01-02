//! What is done with the hits of a request (cfm_waf's judge.rs, NATIVE-WAF-DECIDE.md): CFM's Lua asks
//! `cfm_waf_decide_v1` and does what it says.
//!
//! ```c
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t flags;        /* 1: the site's owner switched the WAF off: named vulnerabilities
//!                               and webshells only; 2: the host is one of a panel's proxy
//!                               subdomains; 4: ... its web disk */
//!     cfm_waf_str_t line;    /* the hits on the body, as $cfm_waf_hits or cfm_waf_body_v1 says
//!                               them; NULL: none */
//!     const uint32_t *skip;  /* what the site sets for itself, as cfm_waf_excluded_v1 has it: a rule's number,
//!                               and above its 16 bits what the rule does there (engine 24), 0: it does not count */
//!     size_t skips;
//!     cfm_waf_str_t count_as; /* whom a login is counted to: the client's address, or its network; empty:
//!                               nobody, and nobody is over a limit */
//!     size_t wide;           /* how much of the body the second look reads; 0: there is none */
//!     uint32_t after_challenge, after_high_risk; /* what becomes of a challenge of a client who has solved
//!                               one, of any and of a high-risk family: 1 logonly, 5 block */
//! } cfm_waf_decide_t;
//! typedef struct { uint32_t id, action, ttl, was; cfm_waf_str_t reason; } cfm_waf_ruling_t;
//!                            /* action: 1 logonly, 2 challenge, 3 challenge_v2,
//!                               4 challenge_click, 5 block; was (engine 24): 0, or the site set the action, and
//!                               without that it would have been: one more than an action, 1: it would have said
//!                               nothing. A block that was none refuses there, and is no reason for a ban. */
//! typedef struct { uint32_t id, reserved; cfm_waf_str_t text; } cfm_waf_note_t;
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t hits, notes, silents;
//!     uint32_t head;         /* which hit heads the verdict, from 1; 0: there is none */
//!     uint32_t cleared, cleared_head, turned; /* the action and the headline for a client who has solved a
//!                               challenge; turned: it was a challenge */
//!     uint32_t uncounted;    /* this login could not be counted for a rule: 1: 501, 2: 502, 4: 512 */
//!     uint32_t failed;       /* 1: the judge panicked, and this is the strongest action of the hits, as one of
//!                               rule 614's (`WAF_UNREAD:JUDGE`), whatever that rule's own mode is; or the rules
//!                               could not even be asked, and this is rule 614's own hit (`WAF_UNREAD:ENGINE`,
//!                               engine 22) */
//!     const cfm_waf_ruling_t *hit;  /* in the order they were found */
//!     const cfm_waf_note_t *note;   /* what is to be logged of a rule */
//!     const uint32_t *silent; /* the rules that could not say, for a reason that is not the request's */
//! } cfm_waf_decision_t;
//! int cfm_waf_decide_v1(void *r, const cfm_waf_request_t *in, const cfm_waf_decide_t *how,
//!                       cfm_waf_decision_t *out);
//! ```
//!
//! The whole of it in one call: it asks the rules on the request, as `cfm_waf_request_v1` does, counts what is
//! to be counted, looks at more of the body where the verdict needs it, and decides. 0: `out` is written, its
//! memory this worker's and good until the next call. Less: there is no verdict: -1 no rules, -2 not a call this
//! engine knows, -5 `line` is none that this engine writes for these rules: never taken for a body without a hit.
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
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use cfm_waf::judge::{After, Case, Cleared, Host, Line, Mode, Names, Node, Site, Verdict};
use cfm_waf::{Answer, Asked, Hit, RuleSet, files};
use ngx::ffi::ngx_http_request_t;

use crate::waf::WORKER_SET;
use crate::waf_body::read_as_post;
use crate::waf_rate::cfm_waf_rate_v1;
use crate::waf_request::{BAD_CALL, In, NO_RULES, Str, asked, faults, file_name, panicked};

const NO_LINE: c_int = -5;

const CRITICAL_ONLY: u32 = 1;
const PANEL: u32 = 2;
const WEB_DISK: u32 = 4;
/// More excludes than there can be rules: not a call of ours.
const MAX_SKIPS: usize = 4096;

#[repr(C)]
pub struct Ruling {
    id: u32,
    action: u32,
    ttl: u32,
    was: u32,
    reason: Str,
}

#[repr(C)]
pub struct Note {
    id: u32,
    reserved: u32,
    text: Str,
}

/// What the last verdict's pointers point to.
#[derive(Default)]
struct Held {
    verdict: Verdict,
    hits: Vec<Ruling>,
    notes: Vec<Note>,
    silent: Vec<u32>,
    cleared: Option<Cleared>,
    uncounted: u32,
    failed: bool,
    /// whose it is: the request's address, and its connection's number
    of: (usize, u64),
}

impl Held {
    fn say(&self, o: &mut Decision) {
        o.hits = self.hits.len() as u32;
        o.notes = self.notes.len() as u32;
        o.silents = self.silent.len() as u32;
        o.head = self.verdict.head.map_or(0, |i| i as u32 + 1);
        o.cleared = self.cleared.as_ref().map_or(0, |c| c.action as u32);
        o.cleared_head = self.cleared.as_ref().map_or(0, |c| c.head as u32 + 1);
        o.turned = self.cleared.as_ref().is_some_and(|c| c.converted).into();
        o.uncounted = self.uncounted;
        o.failed = self.failed.into();
        o.hit = self.hits.as_ptr();
        o.note = self.notes.as_ptr();
        o.silent = self.silent.as_ptr();
    }

    fn hold(&mut self, verdict: Verdict) {
        self.verdict = verdict;
        self.hits.clear();
        self.hits.extend(self.verdict.hits.iter().map(|x| Ruling {
            id: x.id,
            action: x.action as u32,
            ttl: x.ttl,
            was: x.was.map_or(0, |m| m as u32 + 1),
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

/// What the node sets for the judge: by the daemon's file (waf_settings.rs), else as this worker's Lua told it.
fn node() -> Rc<Node> {
    crate::waf_settings::judge().unwrap_or_else(|| NODE.with_borrow(Rc::clone))
}

fn listed(skip: *const u32, n: usize) -> bool {
    n == 0 || (n <= MAX_SKIPS && !skip.is_null())
}

/// # Safety
/// `skip` points to `n` of them, or `n` is 0.
unsafe fn site(skip: *const u32, n: usize) -> Site {
    match n {
        0 => Site::default(),
        // SAFETY: as above
        n => Site::read(unsafe { core::slice::from_raw_parts(skip, n) }),
    }
}

/// A rule that counts, as the caller is told that it could not.
fn bit(id: u32) -> u32 {
    match id {
        501 => 1,
        502 => 2,
        512 => 4,
        _ => 0,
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

impl Decide {
    /// `skip` and `count_as` have to live as long as this is used.
    pub(crate) fn of(critical: bool, skip: &[u32], count_as: &[u8], wide: usize, (after_challenge, after_high_risk): (u32, u32), line: Option<&[u8]>) -> Decide {
        Decide {
            size: size_of::<Decide>() as u32,
            flags: if critical { CRITICAL_ONLY } else { 0 },
            line: line.map_or(Str::none(), Str::of),
            skip: skip.as_ptr(),
            skips: skip.len(),
            count_as: Str::of(count_as),
            wide,
            after_challenge,
            after_high_risk,
        }
    }

    /// What is not the same in another's.
    ///
    /// # Safety
    /// Both point to what they say.
    unsafe fn differ(&self, o: &Decide) -> Vec<&'static str> {
        // SAFETY: as above
        unsafe {
            let same = |a: Str, b: Str| a.get().unwrap_or_default() == b.get().unwrap_or_default();
            let skips = |d: &Decide| {
                let mut all = if d.skips == 0 || !listed(d.skip, d.skips) { Vec::new() } else { core::slice::from_raw_parts(d.skip, d.skips).to_vec() };
                all.sort_unstable();
                all
            };
            [
                ("site", self.flags == o.flags),
                ("line", same(self.line, o.line)),
                ("skip", skips(self) == skips(o)),
                ("count_as", same(self.count_as, o.count_as)),
                ("wide", self.wide == o.wide),
                ("after", (self.after_challenge, self.after_high_risk) == (o.after_challenge, o.after_high_risk)),
            ]
            .into_iter()
            .filter(|(_, same)| !same)
            .map(|(name, _)| name)
            .collect()
        }
    }
}

/// How long the window is in which rule 501 counts a client's logins, for a worker's own node.
pub(crate) fn logins_secs() -> u32 {
    node().limit(501).map_or(20, |(secs, _)| secs)
}

impl Decision {
    pub(crate) fn empty() -> Decision {
        // SAFETY: numbers and pointers, for which 0 is a value
        Decision { size: size_of::<Decision>() as u32, ..unsafe { core::mem::zeroed() } }
    }

    /// Nothing matched, and there is nothing to say of it in the log.
    pub(crate) fn quiet(&self) -> bool {
        self.hits == 0 && self.notes == 0 && !self.lacks()
    }

    /// Something could not be said, for a reason that is not the request's.
    pub(crate) fn lacks(&self) -> bool {
        self.silents != 0 || self.uncounted != 0 || self.failed != 0
    }
}

/// The last verdict, as the judge made it, if it is this request's and there is nothing about it that only the Lua counts: a rule that could not say, a
/// login that could not be counted, a judge that fell over. `any`: with these too, for a request that cannot be the Lua's any more.
///
/// # Safety
/// `r` is live.
pub(crate) unsafe fn held(r: *mut ngx_http_request_t, any: bool) -> Option<(Verdict, Option<Cleared>)> {
    // SAFETY: as above
    let of = unsafe { crate::verdict::name(r) };
    HELD.with_borrow(|h| (h.of == of && (any || !h.failed && h.uncounted == 0 && h.silent.is_empty())).then(|| (h.verdict.clone(), h.cleared)))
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
/// `r` is the live request the caller runs for; `input`, `how` and `out` point to their
/// structs, and what these point to is there, for the length of the call. To be called in a
/// worker's own thread.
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
    // SAFETY: the worker's set lives with its cycle; the rest is the caller's word. Each `size`
    // is read before anything behind it
    unsafe {
        let set = &*set;
        if ((*out).size as usize) < size_of::<Decision>() || ((*how).size as usize) < size_of::<Decide>() || !In::whole(input) {
            return BAD_CALL;
        }
        let how = &*how;
        // cfm-edge has asked about this request itself, just now (verdict.rs)
        let given = crate::verdict::given(r);
        let same = crate::panel::asked(r, |ours, as_| {
            let mut all = ours.differ(&*input);
            all.extend(as_.differ(how));
            all
        });
        // (an answer to another question is none: this one is then answered anew)
        if given && same {
            HELD.with_borrow(|h| h.say(&mut *out));
            return 0;
        }
        crate::verdict::compare(r, |ours, as_| {
            let mut all = ours.differ(&*input);
            all.extend(as_.differ(how));
            all
        });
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
        let node = node();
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
                    site: &site(how.skip, how.skips),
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
            let (verdict, cleared) = set.judge.nothing_said(&node, &site(how.skip, how.skips), After { challenge, high_risk });
            Said { verdict, cleared, silent: Vec::new(), uncounted: 0, failed: true }
        });
        HELD.with_borrow_mut(|h| {
            h.hold(said.verdict);
            (h.silent, h.cleared, h.uncounted, h.failed) = (said.silent, said.cleared, said.uncounted, said.failed);
            h.of = crate::verdict::name(r);
            h.say(&mut *out);
        });
        0
    }
}
