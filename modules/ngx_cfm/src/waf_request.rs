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
//! A later engine puts its fields behind these; `size` says which the caller has.
//!
//! `cfm_waf_upload_v1`: of a request on whose uploaded files a rule on a body has hit, what CFM's
//! Lua needs beside the hit and has no reader of its own for. Asked of nothing else, so it costs a
//! request without such a hit nothing. What `leave` is worth is the caller's to decide.
//!
//! ```c
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t leave;        /* id 415: 1 the request is WordPress's own media upload, and every
//!                               file in it has a media extension (cfm_waf's files.rs) */
//!     cfm_waf_str_t name;    /* a file's name as it was sent; NULL: not found. id 401: the one it
//!                               refuses; 414: the one in the zip; any other: of the file that the
//!                               body's byte `at` (the hit's `o=`) is in */
//! } cfm_waf_upload_t;
//! int cfm_waf_upload_v1(void *r, const cfm_waf_request_t *in, uint32_t id, size_t at, cfm_waf_upload_t *out);
//! ```
//!
//! 0: `out` is written, its memory this worker's and good until the next call. Less: nothing is
//! reported (`leave` 0, `name` NULL): -2 not a call this engine knows (`out` may be as it was), -4 it
//! panicked (a line at crit says so).
//!
//! `cfm_waf_fields_v1`: which of some names a form carries, for the line that CFM logs of a
//! registration or a contact form (never a value but that of the first name).
//!
//! ```c
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t reserved;     /* 0 */
//!     uint64_t names;        /* bit n: the body has a field of the n-th name */
//!     cfm_waf_str_t first;   /* the first name's value, if every one it was sent with is the
//!                               same; else NULL */
//! } cfm_waf_fields_t;
//! int cfm_waf_fields_v1(void *r, const unsigned char *body, size_t len,
//!                       const unsigned char *names, size_t names_len, cfm_waf_fields_t *out);
//! ```
//!
//! `names`: up to 64 in lowercase, a `,` between two. The body is read by the request's own method
//! and Content-Type, as PHP reads it; one that is no form has none of them. The answers are those of
//! `cfm_waf_upload_v1`.

use core::ffi::{c_int, c_void};
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;

use cfm_waf::{Answer, Asked, Hit, fields, files};
use ngx::ffi::{NGX_LOG_CRIT, ngx_http_request_t};
use ngx::ngx_log_error;

use crate::shared::str_of;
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
    /// the request it was about, and the hits of the answer before it
    of: usize,
    before: (usize, Vec<Hit>, Vec<u32>),
}

thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
}

/// The last answer's hits and what could not say, for the judge; `twice`: those of the one
/// before it, and the hits of the last next to them. `None`: it was about another request.
pub(crate) fn with_answers<T>(r: *mut ngx_http_request_t, twice: bool, f: impl FnOnce(&[Hit], &[u32], &[Hit]) -> T) -> Option<T> {
    HELD.with_borrow(|h| match twice {
        _ if h.of != r as usize => None,
        false => Some(f(&h.hits, &h.unread, &[])),
        true if h.before.0 != h.of => None,
        true => Some(f(&h.before.1, &h.before.2, &h.hits)),
    })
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
            h.before = (h.of, std::mem::replace(&mut h.hits, a.hits), std::mem::replace(&mut h.unread, a.unread));
            h.of = r as usize;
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

/// What `cfm_waf_upload_v1` answers.
#[repr(C)]
pub struct UploadOut {
    size: u32,
    leave: u32,
    name: Str,
}

const LEAVE_WORDPRESS: u32 = 1;

/// The name of the file that a rule's hit is in.
pub(crate) fn file_name(q: &Asked, id: u32, at: usize) -> Option<Vec<u8>> {
    match id {
        401 => files::refused(q).map(|n| n.into_owned()),
        414 => files::zipped(q).map(|n| n.into_owned()),
        _ => files::at(q, at),
    }
}

thread_local! {
    /// What the last answer's string is: a file's name or a field's value.
    static NAME: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_waf_request_v1`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_upload_v1(
    r: *mut c_void,
    input: *const In,
    id: u32,
    at: usize,
    out: *mut UploadOut,
) -> c_int {
    if out.is_null() {
        return BAD_CALL;
    }
    // SAFETY: the caller's word; each `size` is read before anything behind it
    unsafe {
        if ((*out).size as usize) < size_of::<UploadOut>() {
            return BAD_CALL;
        }
        (*out).leave = 0;
        (*out).name = Str::none();
        if r.is_null() || input.is_null() || ((*input).size as usize) < SECOND_IN {
            return BAD_CALL;
        }
        let r = r as *mut ngx_http_request_t;
        let said = catch_unwind(AssertUnwindSafe(|| {
            asked(r, input, |q| {
                (file_name(q, id, at), if id == 415 && files::wordpress_media(q) { LEAVE_WORDPRESS } else { 0 })
            })
        }));
        let Ok((name, leave)) = said else {
            return panicked(r, "the files of an upload");
        };
        (*out).leave = leave;
        if let Some(name) = name {
            NAME.with_borrow_mut(|held| {
                *held = name;
                (*out).name = Str::of(held);
            });
        }
        0
    }
}

/// What `cfm_waf_fields_v1` answers.
#[repr(C)]
pub struct FieldsOut {
    size: u32,
    reserved: u32,
    names: u64,
    first: Str,
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for; `body` points to `len` bytes, `names` to
/// `names_len` and `out` to its struct, for the length of the call. To be called in a worker's own
/// thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_fields_v1(
    r: *mut c_void,
    body: *const u8,
    len: usize,
    names: *const u8,
    names_len: usize,
    out: *mut FieldsOut,
) -> c_int {
    if out.is_null() {
        return BAD_CALL;
    }
    // SAFETY: the caller's word; `size` is read before anything behind it
    unsafe {
        if ((*out).size as usize) < size_of::<FieldsOut>() {
            return BAD_CALL;
        }
        (*out).names = 0;
        (*out).first = Str::none();
        let (Some(body), Some(names)) = (Str { data: body, len }.get(), Str { data: names, len: names_len }.get()) else {
            return BAD_CALL;
        };
        if r.is_null() {
            return BAD_CALL;
        }
        let r = r as *mut ngx_http_request_t;
        let said = catch_unwind(AssertUnwindSafe(|| {
            let hs = headers(r);
            let names: Vec<&[u8]> = names.split(|&c| c == b',').collect();
            let method = str_of(&(*r).method_name);
            fields::named(&Asked { method, body: Some(body), headers: &hs, ..Asked::default() }, &names)
        }));
        let Ok((found, first)) = said else {
            return panicked(r, "the fields of a form");
        };
        (*out).names = found;
        if let Some(v) = first {
            NAME.with_borrow_mut(|held| {
                *held = v;
                (*out).first = Str::of(held);
            });
        }
        0
    }
}
