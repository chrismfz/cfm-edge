//! `cfm_http3` and `cfm_alt_svc`: which sites offer HTTP/3 (NATIVE-FLOW.md, "Step 6"; the list and its reading are the
//! `cfm_cache` crate's `hosts.rs`).
//!
//! With `cfm_http3 <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` in the http block each worker has the
//! list the cfm daemon writes (`/var/lib/cfm/http3.policy`; `watch.rs`). Where `cfm_alt_svc on;` stands (http, server,
//! location), every answer for a host on it says `Alt-Svc: h3=":443"; ma=300`, in the place of any the site sent.
//!
//! In doubt a browser is not told: no list, a damaged one, or a host that is not on it is an answer without the
//! header, and that visitor stays on HTTP/2. Off by default, and then no filter is installed.

use core::ffi::{c_char, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use std::panic::{AssertUnwindSafe, catch_unwind};

use cfm_cache::Hosts;
use ngx::ffi::{
    NGX_LOG_INFO, ngx_command_t, ngx_conf_t, ngx_cycle_t, ngx_flag_t, ngx_http_output_header_filter_pt, ngx_http_request_t,
    ngx_http_top_header_filter, ngx_int_t, ngx_list_push, ngx_log_t, ngx_str_t, ngx_table_elt_t,
};
use ngx::http::HttpModuleLocationConf;
use ngx::ngx_log_error;

use crate::certs::MainConf;
use crate::shared::{sha256, str_of};
use crate::watch::{self, Conf, Held, Watch};
use crate::{Module, UNSET};

const NAME: &str = "Alt-Svc";
/// (a short life: a site taken off the list is on HTTP/2 again within minutes)
const VALUE: &str = "h3=\":443\"; ma=300";

/// Whether any location of the configuration being read has it on: lib.rs `ANY_ON`.
pub static ANY: AtomicBool = AtomicBool::new(false);

/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above
    unsafe { watch::directive(cf, &mut (*(conf as *mut MainConf)).http3) }
}

/// `cfm_alt_svc`, merged.
pub fn merge(own: &mut ngx_flag_t, prev: ngx_flag_t) {
    if *own == UNSET {
        *own = if prev == UNSET { 0 } else { prev };
    }
    if *own == 1 {
        ANY.store(true, Ordering::Relaxed);
    }
}

impl Held for Hosts {
    const NAME: &'static str = "cfm_http3";

    fn open(file: Vec<u8>) -> Result<Self, String> {
        // a file is the daemon's, but a worker must not end for one
        catch_unwind(|| Hosts::open(&file, sha256)).unwrap_or_else(|_| Err("its reader panicked".into()))
    }

    fn seq(&self) -> u64 {
        self.seq()
    }

    fn written(&self) -> i64 {
        self.written()
    }

    fn counts(&self, o: &mut String) {
        for (name, n) in ["hosts", "wild", "left_out"].iter().zip(self.counts()) {
            let _ = write!(o, r#","{name}":{n}"#);
        }
    }
}

static mut WORKER: *mut Watch<Hosts> = ptr::null_mut();
/// The directive is there, and the header is (a worker's, for the status).
static ON: AtomicBool = AtomicBool::new(false);
static SAYS: AtomicBool = AtomicBool::new(false);

/// # Safety
/// A new worker with its live cycle.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    // SAFETY: as above
    unsafe { WORKER = Watch::start(cycle, c) };
    ON.store(true, Ordering::Relaxed);
}

/// In a new process, whether the configuration it runs has the header somewhere. One line, as `cfm_body`'s.
pub fn start(says: bool, log: *mut ngx_log_t) {
    SAYS.store(says, Ordering::Relaxed);
    ngx_log_error!(
        NGX_LOG_INFO,
        log,
        "ngx_cfm: cfm_alt_svc {}",
        if says { "on: header filter installed" } else { "off everywhere: no header filter" }
    );
}

/// The part of the module's status: of the worker that is asked.
pub fn status(o: &mut String) {
    match worker() {
        Some(w) => w.status(o),
        None if ON.load(Ordering::Relaxed) => o.push_str(r#"{"state":"failed"}"#),
        None => o.push_str(r#"{"state":"off"}"#),
    }
    if o.pop() == Some('}') {
        let _ = write!(o, r#","alt_svc":{}}}"#, SAYS.load(Ordering::Relaxed));
    }
}

fn worker() -> Option<&'static Watch<Hosts>> {
    // SAFETY: as in tables.rs
    unsafe { ptr::addr_of!(WORKER).read().as_ref() }
}

static mut NEXT: ngx_http_output_header_filter_pt = None;

/// # Safety
/// From this module's postconfiguration, once for a configuration.
pub unsafe fn install() {
    // SAFETY: the master's only thread; nginx's own filters are in the chain by then
    unsafe {
        NEXT = ngx_http_top_header_filter;
        ngx_http_top_header_filter = Some(header_filter);
    }
}

unsafe extern "C" fn header_filter(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a live request whose headers are about to go out; NEXT is the filter that
    // was first before
    unsafe {
        if r == (*r).main && Module::location_conf(&*r).is_some_and(|c| c.alt_svc == 1) && listed(r) && !say(r) {
            return ngx::core::Status::NGX_ERROR.into();
        }
        match NEXT {
            Some(next) => next(r),
            None => ngx::core::Status::NGX_ERROR.into(),
        }
    }
}

/// Is the request's host on the list?
///
/// # Safety
/// `r` is live.
unsafe fn listed(r: *mut ngx_http_request_t) -> bool {
    let Some(x) = worker().and_then(Watch::held).filter(|x| !x.is_empty()) else {
        return false;
    };
    // SAFETY: the request's own string: its Host, or the name in its first line, checked and in lower case ($host)
    let host = unsafe { str_of(&(*r).headers_in.server) };
    catch_unwind(AssertUnwindSafe(|| x.has(host))).unwrap_or(false)
}

/// The header, alone of its name; false: no memory.
///
/// # Safety
/// `r` is live and its headers have not gone out.
unsafe fn say(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: the list nginx made of the answer's headers: parts of `nelts` elements each; a `hash` of 0 is how nginx
    // itself takes one out. The texts are static, and nginx only reads them.
    unsafe {
        let list = &raw mut (*r).headers_out.headers;
        let mut part: *const _ = &raw const (*list).part;
        while !part.is_null() {
            let elts = (*part).elts as *mut ngx_table_elt_t;
            for i in 0..(*part).nelts as usize {
                let h = &mut *elts.add(i);
                if h.hash != 0 && str_of(&h.key).eq_ignore_ascii_case(NAME.as_bytes()) {
                    h.hash = 0;
                }
            }
            part = (*part).next;
        }
        let h = ngx_list_push(list) as *mut ngx_table_elt_t;
        if h.is_null() {
            return false;
        }
        let text = |s: &'static str| ngx_str_t { len: s.len(), data: s.as_ptr() as *mut u8 };
        ptr::write_bytes(h, 0, 1);
        (*h).hash = 1;
        (*h).key = text(NAME);
        (*h).value = text(VALUE);
        true
    }
}
