//! `cfm_clear_guard on|off;`: a site may not set or delete the challenge's cookies
//! (NATIVE-CLEARANCE.md, C5; `cfm_clear::cookies`).
//!
//! A header filter in front of every other one, the Lua's too: what it takes out is gone for
//! them (CFM's cache asks which cookies an answer sets). It acts on an answer of the site
//! alone, which CFM's configuration names in `$cfm_upstream`; the challenge server sets and
//! revokes these cookies itself. A line the edge added to such an answer (a renewed
//! clearance) is in `$cfm_edge_sc`, and stays.
//!
//! Off by default, and then no filter is installed. The directive needs both variables: a
//! configuration without them fails `-t` ("unknown variable").

use core::ffi::{c_char, c_void};
use core::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cfm_clear::cookies::{of_challenge, of_edge};
use ngx::ffi::{
    NGX_LOG_INFO, NGX_LOG_WARN, ngx_command_t, ngx_conf_t, ngx_flag_t, ngx_http_get_flushed_variable,
    ngx_http_get_variable_index, ngx_http_output_header_filter_pt, ngx_http_request_t,
    ngx_http_top_header_filter, ngx_int_t, ngx_log_t, ngx_str_t, ngx_table_elt_t, ngx_uint_t,
};
use ngx::http::HttpModuleLocationConf;
use ngx::{ngx_log_error, ngx_string};

use crate::{LocConf, Module, UNSET};

/// `$cfm_upstream` where the site answered: proxied, from its static files' cache, from the
/// page cache.
const SITE: [&[u8]; 3] = [b"cfm_apache", b"cfm_apache_static", b"cfm_apache_micro"];

/// Whether any location of the configuration being read has it on: lib.rs `ANY_ON`. Not what
/// a process runs: a configuration that is refused has cleared it.
pub static ANY: AtomicBool = AtomicBool::new(false);

/// Whether this process' configuration has it on.
pub static ON: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
pub struct Conf {
    on: ngx_flag_t,
    /// `$cfm_upstream` and `$cfm_edge_sc`, where `on` was set
    upstream: ngx_int_t,
    edge: ngx_int_t,
}

impl Default for Conf {
    fn default() -> Self {
        Conf { on: UNSET, upstream: UNSET as ngx_int_t, edge: UNSET as ngx_int_t }
    }
}

impl Conf {
    pub fn merge(&mut self, prev: &Conf) {
        if self.on == UNSET {
            *self = *prev;
        }
        if self.on == 1 {
            ANY.store(true, Ordering::Relaxed);
        }
    }
}

/// `cfm_clear_guard on|off`.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: nginx calls it with the configuration being parsed (the name and one value)
    // and this module's location conf
    unsafe {
        let c = &mut (*(conf as *mut LocConf)).guard;
        if c.on != UNSET {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let v = bytes(*((*(*cf).args).elts as *const ngx_str_t).add(1));
        if v.eq_ignore_ascii_case(b"off") {
            c.on = 0;
            return ptr::null_mut();
        }
        if !v.eq_ignore_ascii_case(b"on") {
            return c"must be on or off".as_ptr() as *mut c_char;
        }
        c.upstream = ngx_http_get_variable_index(cf, &mut ngx_string!("cfm_upstream"));
        c.edge = ngx_http_get_variable_index(cf, &mut ngx_string!("cfm_edge_sc"));
        if c.upstream < 0 || c.edge < 0 {
            return c"no room for its variables".as_ptr() as *mut c_char;
        }
        c.on = 1;
    }
    ptr::null_mut()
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

/// In a new process, `on` of the configuration it runs. One line, as `cfm_body`'s.
pub fn start(on: bool, log: *mut ngx_log_t) {
    ON.store(on, Ordering::Relaxed);
    ngx_log_error!(
        NGX_LOG_INFO,
        log,
        "ngx_cfm: cfm_clear_guard {}",
        if on { "on: header filter installed" } else { "off everywhere: no header filter" }
    );
}

unsafe extern "C" fn header_filter(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a live request whose headers are about to go out;
    // NEXT is the filter that was first before
    unsafe {
        if let Some(c) = Module::location_conf(&*r).map(|c| c.guard).filter(|c| c.on == 1) {
            guard(r, &c);
        }
        match NEXT {
            Some(next) => next(r),
            None => ngx::core::Status::NGX_ERROR.into(),
        }
    }
}

/// # Safety
/// As the filter's.
unsafe fn guard(r: *mut ngx_http_request_t, c: &Conf) {
    // SAFETY: the list nginx made of the answer's headers: parts of `nelts` elements each; a
    // `hash` of 0 is how nginx itself takes one out
    unsafe {
        // read when the first such line is met: few answers have one
        let mut edge: Option<&[u8]> = None;
        let mut part: *const _ = &raw const (*r).headers_out.headers.part;
        while !part.is_null() {
            let elts = (*part).elts as *mut ngx_table_elt_t;
            for i in 0..(*part).nelts as usize {
                let h = &mut *elts.add(i);
                if h.hash == 0 || !bytes(h.key).eq_ignore_ascii_case(b"Set-Cookie") {
                    continue;
                }
                let line = bytes(h.value);
                let Some(name) = of_challenge(line) else { continue };
                let edge = match edge {
                    Some(e) => e,
                    None => {
                        if !SITE.contains(&value(r, c.upstream)) {
                            return;
                        }
                        *edge.insert(value(r, c.edge))
                    }
                };
                if !of_edge(line, edge) {
                    h.hash = 0;
                    warn(r, name);
                }
            }
            part = (*part).next;
        }
    }
}

/// cfm-edge itself adds this line to an answer of the site (clear.rs): it is put with those that stay, as `cfm.lua` does.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn ours(r: *mut ngx_http_request_t, line: &[u8]) {
    // SAFETY: as above; the index is the configuration's, the text the request's
    unsafe {
        let Some(c) = Module::location_conf(&*r).map(|c| c.guard).filter(|c| c.on == 1) else { return };
        let all = match value(r, c.edge) {
            b"" => crate::flow::keep(r, &[line]),
            had => crate::flow::keep(r, &[had, b"\n", line]),
        };
        if let Some(all) = all {
            crate::flow::set(r, c.edge, all);
        }
    }
}

/// A variable's value; empty when it has none.
///
/// # Safety
/// `r` is live, `index` the configuration's; good until the variable is set again.
unsafe fn value<'a>(r: *mut ngx_http_request_t, index: ngx_int_t) -> &'a [u8] {
    // SAFETY: as above
    unsafe {
        let v = ngx_http_get_flushed_variable(r, index as ngx_uint_t);
        if v.is_null() || (*v).not_found() != 0 {
            return &[];
        }
        bytes(ngx_str_t { len: (*v).len() as usize, data: (*v).data })
    }
}

/// # Safety
/// `s` holds its length of live bytes for as long as the answer is used.
unsafe fn bytes<'a>(s: ngx_str_t) -> &'a [u8] {
    if s.len == 0 || s.data.is_null() {
        return &[];
    }
    // SAFETY: as above
    unsafe { core::slice::from_raw_parts(s.data, s.len) }
}

/// In each worker one line for a host in ten minutes, and 50 in all: a site that does this does it on
/// every page, and the host is the client's to choose.
const EVERY: Duration = Duration::from_secs(600);
const MOST: usize = 50;
static SAID: Mutex<(Option<Instant>, Vec<String>)> = Mutex::new((None, Vec::new()));

/// # Safety
/// `r` is live.
unsafe fn warn(r: *mut ngx_http_request_t, name: &[u8]) {
    // SAFETY: the request's own strings
    let (host, log) = unsafe { (bytes((*r).headers_in.server), (*(*r).connection).log) };
    let host = readable(host, 128);
    let Ok(mut said) = SAID.lock() else { return };
    let now = Instant::now();
    if said.0.is_none_or(|t| now.duration_since(t) >= EVERY) {
        *said = (Some(now), Vec::new());
    }
    if said.1.len() >= MOST || said.1.contains(&host) {
        return;
    }
    ngx_log_error!(
        NGX_LOG_WARN,
        log,
        "ngx_cfm: cfm_clear_guard: a site's Set-Cookie for {} removed (it may not set or delete the challenge's cookies; a cookie-consent plugin that clears unknown cookies does) host={}",
        readable(name, 32),
        if host.is_empty() { "-" } else { &host }
    );
    said.1.push(host);
}

/// `s` as one token for the log.
fn readable(s: &[u8], most: usize) -> String {
    s.iter().take(most).map(|&b| if b.is_ascii_alphanumeric() || b".-:[]_".contains(&b) { b as char } else { '?' }).collect()
}
