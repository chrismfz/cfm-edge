//! `cfm_waf_body_v1`: what `$cfm_waf_hits` and `$cfm_body_facts` would say of a body that
//! did not come through nginx's body filter: the POST that CFM kept while its visitor
//! solved a challenge, and that its Lua puts back (`ngx.req.set_body_data`). Without it no
//! rule on a body runs on such a request. It decides nothing.
//!
//! ```c
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     cfm_waf_str_t hits;    /* as $cfm_waf_hits; NULL: no rule on a body */
//!     cfm_waf_str_t facts;   /* as $cfm_body_facts; NULL: cfm_body is off here */
//! } cfm_waf_lines_t;
//! int cfm_waf_body_v1(void *r, const unsigned char *body, size_t len, cfm_waf_lines_t *out);
//! ```
//!
//! To be called when the request has the method and the Content-Type that the body goes on
//! with, and with the whole of it: both are read as they are now. 0: `out` is written; its
//! memory is this worker's and good until the next call. Less: nothing is reported, and
//! `out` holds NULLs: -1 there is nothing here to read a body, -4 it panicked (a line at
//! crit says so); -2 is not a call this engine knows, and `out` may be as it was.

use core::ffi::{c_int, c_void};
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use ngx::ffi::{NGX_LOG_CRIT, ngx_http_request_t};
use ngx::http::HttpModuleLocationConf;
use ngx::ngx_log_error;

use crate::waf::{self, WORKER_SET};
use crate::waf_request::Str;
use crate::{Module, content_type, facts_line, scanner};

const NOTHING: c_int = -1;
const BAD_CALL: c_int = -2;
const PANICKED: c_int = -4;

#[repr(C)]
pub struct Lines {
    size: u32,
    hits: Str,
    facts: Str,
}

/// The last answer's lines.
#[derive(Default)]
struct Held {
    hits: Option<Vec<u8>>,
    facts: Option<Vec<u8>>,
}

thread_local! {
    static HELD: RefCell<Held> = RefCell::default();
}

/// # Safety
/// `r` is a live request, to be read in its worker's own thread.
unsafe fn read(r: *mut ngx_http_request_t, body: &[u8]) -> Option<Held> {
    // SAFETY: the worker's set lives with its cycle; the rest is the caller's word
    unsafe {
        let main = (*r).main;
        let lcf = Module::location_conf(&*main);
        let on = lcf.is_some_and(|c| c.body == 1);
        let set = WORKER_SET.load(std::sync::atomic::Ordering::Relaxed).as_ref();
        let set = set.filter(|s| !s.rules.is_empty());
        if !on && set.is_none() {
            return None;
        }
        let t = Instant::now();
        let mut kept = set.map(|s| waf::Capture::new(s, main));
        let scan = on.then(|| {
            let ct = content_type((*main).headers_in.content_type);
            scanner(&ct, lcf.map(|c| c.max_uploads), kept.as_ref())
        });
        if let Some(w) = kept.as_mut() {
            w.feed(body);
        }
        let facts = scan.map(|mut s| {
            s.feed(body);
            let mut f = s.finish();
            if let Some(w) = kept.as_mut() {
                w.facts(&mut f);
            }
            facts_line(&f, false, t.elapsed().as_micros() as u64)
        });
        let hits = set.zip(kept).map(|(s, w)| w.line(s, main));
        Some(Held { hits, facts })
    }
}

/// The two lines, of hits and of facts, on a body that was put back; None: nothing is reported.
///
/// # Safety
/// `r` is a live request, to be read in its worker's own thread, with the method and type that `body` came with.
pub(crate) unsafe fn put_back(r: *mut ngx_http_request_t, body: &[u8]) -> Option<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    cfm_waf::client::caught(true);
    // SAFETY: as above
    let read = catch_unwind(AssertUnwindSafe(|| unsafe { read(r, body) }));
    cfm_waf::client::caught(false);
    let h = read.ok()??;
    Some((h.hits, h.facts))
}

/// The line of hits on a body as if a POST had sent it, whatever the request's method is; None: there is no
/// rule on a body.
///
/// # Safety
/// `r` is a live request, to be read in its worker's own thread.
pub(crate) unsafe fn read_as_post(r: *mut ngx_http_request_t, set: &'static cfm_waf::RuleSet, body: &[u8]) -> Option<Vec<u8>> {
    // SAFETY: as in `read`
    unsafe {
        let main = (*r).main;
        if set.rules.is_empty() {
            return None;
        }
        let mut kept = waf::Capture::of(set, main, b"POST");
        let ct = content_type((*main).headers_in.content_type);
        // without cfm_body the rules on the bytes as they were sent, as of any body here
        let lcf = Module::location_conf(&*main).filter(|c| c.body == 1);
        let scan = lcf.map(|c| scanner(&ct, Some(c.max_uploads), Some(&kept)));
        kept.feed(body);
        if let Some(mut s) = scan {
            s.feed(body);
            kept.facts(&mut s.finish());
        }
        Some(kept.line_of(set, main, b"POST"))
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for; `body` points to `len` bytes and `out` to
/// its struct, for the length of the call. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_body_v1(
    r: *mut c_void,
    body: *const u8,
    len: usize,
    out: *mut Lines,
) -> c_int {
    if out.is_null() {
        return BAD_CALL;
    }
    // SAFETY: the caller's word (above); `size` is read before anything behind it
    unsafe {
        if ((*out).size as usize) < size_of::<Lines>() {
            return BAD_CALL;
        }
        (*out).hits = Str::none();
        (*out).facts = Str::none();
        if r.is_null() || (body.is_null() && len != 0) {
            return BAD_CALL;
        }
        let r = r as *mut ngx_http_request_t;
        let body = match len {
            0 => &[][..],
            _ => core::slice::from_raw_parts(body, len),
        };
        cfm_waf::client::caught(true);
        let read = catch_unwind(AssertUnwindSafe(|| read(r, body)));
        cfm_waf::client::caught(false);
        match read {
            Ok(None) => NOTHING,
            Ok(Some(lines)) => HELD.with_borrow_mut(|h| {
                *h = lines;
                (*out).hits = h.hits.as_deref().map_or(Str::none(), Str::of);
                (*out).facts = h.facts.as_deref().map_or(Str::none(), Str::of);
                0
            }),
            Err(_) => {
                let level = NGX_LOG_CRIT;
                ngx_log_error!(
                    level,
                    (*(*r).connection).log,
                    "ngx_cfm: cfm_waf: a body put back panicked: not reported for this request"
                );
                PANICKED
            }
        }
    }
}
