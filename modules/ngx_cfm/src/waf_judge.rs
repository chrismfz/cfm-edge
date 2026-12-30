//! `cfm_waf_judge_v1`: what is done with the hits of a request (cfm_waf's judge.rs,
//! NATIVE-WAF-DECIDE.md). CFM's Lua decides by its own `check()`; it asks this one next to
//! it, and compares.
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

use core::ffi::{c_int, c_void};
use std::cell::RefCell;
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;

use cfm_waf::judge::{Case, Host, Line, Names, Node, Verdict};
use cfm_waf::{Asked, Hit, files};
use ngx::ffi::ngx_http_request_t;

use crate::waf::WORKER_SET;
use crate::waf_request::{BAD_CALL, In, NO_RULES, Str, asked, file_name, panicked, with_answers};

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
}

thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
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
        let bit = match id {
            501 => 1,
            502 => 2,
            512 => 4,
            _ => return false,
        };
        self.asked |= bit;
        self.over & bit != 0
    }

    fn wider(&mut self) -> Vec<Hit> {
        self.asked |= MORE;
        self.wider.to_vec()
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
        if how.skips > MAX_SKIPS || (how.skip.is_null() && how.skips > 0) {
            return BAD_CALL;
        }
        let skip: HashSet<u32> = match how.skips {
            0 => HashSet::new(),
            n => core::slice::from_raw_parts(how.skip, n).iter().copied().collect(),
        };
        let line = match how.line.get().map(|l| Line::read(l, &set.set_id())) {
            None => Line::default(),
            Some(Some(l)) => l,
            Some(None) => return NO_LINE,
        };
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
                        node: &Node::default(),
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
            h.verdict = verdict;
            h.hits.clear();
            h.hits.extend(h.verdict.hits.iter().map(|x| Ruling {
                id: x.id,
                action: x.action as u32,
                ttl: x.ttl,
                reserved: 0,
                reason: Str::of(&x.reason),
            }));
            h.notes.clear();
            h.notes.extend(h.verdict.evidence.iter().map(|(id, text)| Note { id: *id, reserved: 0, text: Str::of(text) }));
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
