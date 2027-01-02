//! `cfm_waf_request_v1`: the native WAF's rules on a request and the first of its
//! body (`"phase": "request"`), asked once by CFM's Lua where its own rules start
//! (NATIVE-WAF-REQUEST.md). It decides nothing.
//!
//! ```c
//! typedef struct { const unsigned char *data; size_t len; } cfm_waf_str_t;
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t max_headers;  /* the most header lines the caller reads; 0: any */
//!     cfm_waf_str_t method, uri, raw_uri, query, host, cookie;
//!     /* since engine 10; a caller whose size ends in front of them has no body */
//!     cfm_waf_str_t body;    /* what the caller holds of it */
//!     size_t body_budget;    /* how much of it, and of the query next to it, its
//!                               type has read as text */
//!     /* since engine 11; a caller whose size ends in front of them says neither */
//!     uint32_t body_flags;   /* 1: it asks about the body in a second call, and gives
//!                               none in this one; 2: it read none, and will not;
//!                               since engine 12, 4: the request says no length of
//!                               one, and it read none (there may be none) */
//!     uint32_t reserved;     /* 0 */
//!     size_t body_read;      /* how much of a body it reads at most; 0: 32768 */
//!     /* since engine 14; a caller whose size ends in front of them says none of it */
//!     cfm_waf_str_t client;  /* the client's address and ... */
//!     cfm_waf_str_t peer;    /* ... the connection's, as text */
//!     cfm_waf_str_t facts;   /* $cfm_body_facts as the caller read it */
//!     uint32_t client_flags; /* 1: the client's address is a proxy the edge trusts */
//!     uint32_t reserved2;    /* 0 */
//! } cfm_waf_request_t;       /* data NULL: the caller does not say */
//! typedef struct {
//!     uint32_t id, number, flags, offset;
//!     cfm_waf_str_t tag, value;
//! } cfm_waf_hit_t;           /* number: what a check counted (201: the score, 102:
//!                               the length, 307: 1 for one from elsewhere, …; what 337,
//!                               502, 510 to 512 and 531 say with it: src/login.rs), else 0;
//!                               flags: 0 so far */
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t hits, unread;
//!     const cfm_waf_hit_t *hit;
//!     const uint32_t *unread_id;
//! } cfm_waf_answer_t;
//! int cfm_waf_request_v1(void *r, const cfm_waf_request_t *in, cfm_waf_answer_t *out);
//! ```
//!
//! 0: every rule that loaded was asked (`cfm_waf_loaded_v1` with no set says which)
//! and none hit, the answer of nearly every request, and `out` need not be read. More: that many hits and rules not reported, in
//! `out`, whose memory is this worker's and good until the next call. Less:
//! nothing is reported and the Lua's rules decide: -1 there is no rule to ask
//! (no `cfm_waf_rules`, or no worker), -2 not a call this engine knows. (-3, more header
//! lines than `max_headers`, until engine 17: a sender chose that. Since 18 the first
//! `max_headers` are read, as the caller reads them.)
//!
//! A later engine puts its fields behind these; `size` says which the caller has. CFM asks `cfm_waf_decide_v1`
//! (`waf_judge.rs`); this is the rules without the verdict, for the tests.

use core::ffi::{c_int, c_void};
use std::cell::RefCell;
use std::sync::atomic::Ordering;

use cfm_waf::{Answer, Asked, Hit, files};
use ngx::ffi::{NGX_LOG_CRIT, ngx_http_request_t};
use ngx::ngx_log_error;

use crate::waf::{WORKER_SET, headers};

pub(crate) const NO_RULES: c_int = -1;
pub(crate) const BAD_CALL: c_int = -2;
const PANICKED: c_int = -4;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Str {
    data: *const u8,
    len: usize,
}

impl Str {
    pub(crate) fn of(s: &[u8]) -> Str {
        Str { data: s.as_ptr(), len: s.len() }
    }

    pub(crate) fn none() -> Str {
        Str { data: core::ptr::null(), len: 0 }
    }

    /// # Safety
    /// `data` is null or points to `len` bytes that outlive `'a`.
    pub(crate) unsafe fn get<'a>(self) -> Option<&'a [u8]> {
        if self.data.is_null() {
            return None;
        }
        // SAFETY: as above
        Some(unsafe { core::slice::from_raw_parts(self.data, self.len) })
    }
}

#[repr(C)]
pub struct In {
    size: u32,
    max_headers: u32,
    method: Str,
    uri: Str,
    raw_uri: Str,
    query: Str,
    host: Str,
    cookie: Str,
    body: Str,
    body_budget: usize,
    body_flags: u32,
    reserved: u32,
    body_read: usize,
    client: Str,
    peer: Str,
    facts: Str,
    client_flags: u32,
    reserved2: u32,
}

impl In {
    /// A request as [`crate::verdict`] reads it: how many header lines, was a length missing of a body that was not read, how far the engine
    /// reads and what of a body is read; its client, who connected, is the client a trusted proxy's address; what was read of its body, and its facts.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn of(
        method: &ngx::ffi::ngx_str_t,
        uri: &[u8],
        raw_uri: &[u8],
        query: &[u8],
        host: &[u8],
        cookie: &[u8],
        (max_headers, no_length, body_budget, body_read): (u32, bool, usize, usize),
        (client, peer, proxy): (&[u8], &[u8], bool),
        (body, facts): (&[u8], Option<&[u8]>),
    ) -> In {
        In {
            size: size_of::<In>() as u32,
            max_headers,
            method: Str { data: method.data, len: method.len },
            uri: Str::of(uri),
            raw_uri: Str::of(raw_uri),
            query: Str::of(query),
            host: Str::of(host),
            cookie: Str::of(cookie),
            body: Str::of(body),
            body_budget,
            body_flags: if no_length { BODY_UNMEASURED } else { 0 },
            reserved: 0,
            body_read,
            client: Str::of(client),
            peer: Str::of(peer),
            facts: facts.map_or(Str::none(), Str::of),
            client_flags: if proxy { CLIENT_PROXY } else { 0 },
            reserved2: 0,
        }
    }

    /// It has a body that nobody read, or none: nothing is said of one, nor of the address as it was sent.
    pub(crate) fn unread(self) -> In {
        In { raw_uri: Str::none(), body_flags: BODY_UNREAD, ..self }
    }

    /// What is not the same in another's.
    ///
    /// # Safety
    /// Both are [`In::whole`], and point to their bytes.
    pub(crate) unsafe fn differ(&self, o: &In) -> Vec<&'static str> {
        // SAFETY: as above
        let same = |a: Str, b: Str| unsafe { a.get() == b.get() };
        [
            ("headers", self.max_headers == o.max_headers),
            ("method", same(self.method, o.method)),
            ("uri", same(self.uri, o.uri)),
            ("raw_uri", same(self.raw_uri, o.raw_uri)),
            ("query", same(self.query, o.query)),
            ("host", same(self.host, o.host)),
            ("cookie", same(self.cookie, o.cookie)),
            ("body", same(self.body, o.body)),
            ("budget", self.body_budget == o.body_budget),
            ("flags", self.body_flags == o.body_flags),
            ("cut", self.body_read == o.body_read),
            ("client", same(self.client, o.client)),
            ("peer", same(self.peer, o.peer)),
            ("facts", same(self.facts, o.facts)),
            ("proxy", self.client_flags == o.client_flags),
        ]
        .into_iter()
        .filter(|(_, same)| !same)
        .map(|(name, _)| name)
        .collect()
    }

    /// The caller's struct has every field that this engine knows.
    ///
    /// # Safety
    /// `q` points to one whose `size` can be read.
    pub(crate) unsafe fn whole(q: *const In) -> bool {
        // SAFETY: as above
        unsafe { (*q).size as usize >= FOURTH_IN }
    }
}

/// Engine 9's struct ends here, engine 10's and engine 11's there.
const FIRST_IN: usize = core::mem::offset_of!(In, body);
const SECOND_IN: usize = core::mem::offset_of!(In, body_flags);
const THIRD_IN: usize = core::mem::offset_of!(In, client);
/// and engine 14's (its last field is 4 bytes)
const FOURTH_IN: usize = core::mem::offset_of!(In, reserved2) + 4;
/// Only a CFM from before 2026-12-29 can say this one.
const BODY_LATER: u32 = 1;
const BODY_UNREAD: u32 = 2;
const BODY_UNMEASURED: u32 = 4;
const CLIENT_PROXY: u32 = 1;

#[repr(C)]
pub struct HitOut {
    id: u32,
    number: u32,
    flags: u32,
    offset: u32,
    tag: Str,
    value: Str,
}

#[repr(C)]
pub struct Out {
    size: u32,
    hits: u32,
    unread: u32,
    hit: *const HitOut,
    unread_id: *const u32,
}

/// What the last answer's pointers point to.
#[derive(Default)]
struct Held {
    hits: Vec<Hit>,
    out: Vec<HitOut>,
    unread: Vec<u32>,
}

thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
}

/// What the caller says of its request, with the header lines it reads.
///
/// # Safety
/// `r` is a live request, `q` points to an [`In`] whose `size` is at least [`FIRST_IN`], and its strings to
/// their bytes, for the length of the call.
pub(crate) unsafe fn asked<T>(r: *mut ngx_http_request_t, q: *const In, f: impl FnOnce(&Asked) -> T) -> T {
    // SAFETY: as above; no reference to `q`: the caller's may be the shorter one
    unsafe {
        let size = (*q).size as usize;
        let (body, body_budget) = match size < SECOND_IN {
            true => (None, 0),
            false => ((*q).body.get(), (*q).body_budget),
        };
        let (flags, body_read) = match size < THIRD_IN {
            true => (0, 0),
            false => ((*q).body_flags, (*q).body_read),
        };
        let (client, peer, facts, who) = match size < FOURTH_IN {
            true => (None, None, None, 0),
            false => ((*q).client.get(), (*q).peer.get(), (*q).facts.get(), (*q).client_flags),
        };
        let mut hs = headers(r);
        if (*q).max_headers != 0 {
            hs.truncate((*q).max_headers as usize);
        }
        f(&Asked {
            method: (*q).method.get().unwrap_or_default(),
            uri: (*q).uri.get(),
            raw_uri: (*q).raw_uri.get(),
            query: (*q).query.get(),
            host: (*q).host.get(),
            cookie: (*q).cookie.get(),
            body,
            body_budget,
            body_deferred: flags & BODY_LATER != 0,
            body_unread: flags & BODY_UNREAD != 0,
            body_unmeasured: flags & BODY_UNMEASURED != 0,
            body_read,
            client,
            peer,
            proxy: who & CLIENT_PROXY != 0,
            facts,
            headers: &hs,
            ..Asked::default()
        })
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for; `input` and `out` point to
/// their structs, the strings in `input` to their bytes, for the length of the
/// call. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_request_v1(
    r: *mut c_void,
    input: *const In,
    out: *mut Out,
) -> c_int {
    let set = WORKER_SET.load(Ordering::Relaxed);
    if set.is_null() {
        return NO_RULES;
    }
    if r.is_null() || input.is_null() || out.is_null() {
        return BAD_CALL;
    }
    let r = r as *mut ngx_http_request_t;
    // SAFETY: the worker's set lives with its cycle; the rest is the caller's
    // word (above). `size` is read before anything behind it
    unsafe {
        let set = &*set;
        if set.request.is_empty() {
            return NO_RULES;
        }
        if ((*input).size as usize) < FIRST_IN || ((*out).size as usize) < size_of::<Out>() {
            return BAD_CALL;
        }
        let a = asked(r, input, |q| set.ask(q));
        faults(r, &a);
        HELD.with_borrow_mut(|h| {
            (h.hits, h.unread) = (a.hits, a.unread);
            if h.hits.is_empty() && h.unread.is_empty() {
                return 0;
            }
            h.out.clear();
            h.out.extend(h.hits.iter().map(|x| HitOut {
                id: x.id,
                number: x.number,
                flags: 0,
                offset: u32::try_from(x.offset).unwrap_or(u32::MAX),
                tag: Str::of(x.tag.as_bytes()),
                value: Str::of(&x.value),
            }));
            (*out).hits = h.out.len() as u32;
            (*out).unread = h.unread.len() as u32;
            (*out).hit = h.out.as_ptr();
            (*out).unread_id = h.unread.as_ptr();
            (h.out.len() + h.unread.len()) as c_int
        })
    }
}

/// A line for each rule that panicked on this request: at most cfm_waf's FAULTS a rule and worker, and
/// as many for what they share, which is asked again all the same.
///
/// # Safety
/// `r` is a live request.
pub(crate) unsafe fn faults(r: *mut ngx_http_request_t, a: &Answer) {
    for (id, last) in &a.faults {
        let level = NGX_LOG_CRIT;
        let what = match *id {
            cfm_waf::SHARED => "what every request rule needs".to_string(),
            id => format!("rule {id}"),
        };
        // SAFETY: as above
        let log = unsafe { (*(*r).connection).log };
        ngx_log_error!(
            level,
            log,
            "ngx_cfm: cfm_waf: {} panicked: not reported for this request{}",
            what,
            if *last { ", nor for any other in this worker" } else { "" }
        );
    }
}

/// # Safety
/// `r` is a live request.
pub(crate) unsafe fn panicked(r: *mut ngx_http_request_t, what: &str) -> c_int {
    let level = NGX_LOG_CRIT;
    // SAFETY: as above
    let log = unsafe { (*(*r).connection).log };
    ngx_log_error!(level, log, "ngx_cfm: cfm_waf: {} panicked: not reported for this request", what);
    PANICKED
}

/// The name of the file that a rule's hit is in.
pub(crate) fn file_name(q: &Asked, id: u32, at: usize) -> Option<Vec<u8>> {
    match id {
        401 => files::refused(q).map(|n| n.into_owned()),
        414 => files::zipped(q).map(|n| n.into_owned()),
        _ => files::at(q, at),
    }
}
