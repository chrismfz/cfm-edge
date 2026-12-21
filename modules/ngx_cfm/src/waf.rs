//! `cfm_waf_rules <path>;`: the native WAF engine (NATIVE-WAF.md, phase 1).
//!
//! The directive reads CFM's rules file once, at configuration load, in the
//! master: the workers inherit the loaded set, and a reload loads the file
//! again (the old workers keep their set until they drain). The set lives
//! until its cycle's pool is destroyed (a pool cleanup drops it).
//!
//! What it never does: fail `-t`, or decide. A file that is missing, not
//! JSON, of an unknown `version` or of a newer `engine_min` loads no rule (a
//! warn line says why); a rule this engine cannot run is left out
//! (`not_loaded=` in the load line). Each rule left out keeps its Lua twin
//! deciding, because the Lua asks `cfm_waf_loaded_v1` before it trusts a
//! hit. The load line is at warn (nginx copies only warn and above to the
//! stderr of `cfm-edge -t`, where CFM reads it), once per configuration load.
//!
//! Per request it keeps the first 256 bytes of the raw body (in the body
//! filter, ngx_cfm's), and answers `$cfm_waf_hits` once the body was read
//! whole: `v=1 set=<12 hex> done=1 <id>:<tag>;t=…`. A body not read, or cut
//! short, gives no line ("not found"): not reported, never clean.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use cfm_waf::{BodyStatus, Request, RuleSet};
use ngx::ffi::{
    NGX_LOG_WARN, ngx_command_t, ngx_conf_t, ngx_http_request_t, ngx_pool_cleanup_add, ngx_str_t,
    ngx_table_elt_t,
};
use ngx::ngx_log_error;

/// The rules file's largest size this reads (the JSON reader's own bound).
const MAX_FILE: u64 = 8 << 20;

/// Whether the configuration being read has `cfm_waf_rules` (cleared by
/// preconfiguration, set by the directive, read by postconfiguration).
pub static ANY: AtomicBool = AtomicBool::new(false);

/// This worker's set, for `cfm_waf_loaded_v1` (set by init_process from the
/// worker's own cycle; null outside a worker or without the directive).
static WORKER_SET: AtomicPtr<RuleSet> = AtomicPtr::new(ptr::null_mut());

fn str_of(s: &ngx_str_t) -> &[u8] {
    if s.data.is_null() || s.len == 0 {
        return &[];
    }
    // SAFETY: an nginx string of the configuration, alive with the cycle
    unsafe { core::slice::from_raw_parts(s.data, s.len) }
}

unsafe extern "C" fn set_drop(data: *mut c_void) {
    if !data.is_null() {
        // SAFETY: the Box the directive leaked, dropped once by its pool
        drop(unsafe { Box::from_raw(data as *mut RuleSet) });
    }
}

/// `cfm_waf_rules <absolute path>;` (http block).
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's
/// main conf.
pub unsafe extern "C" fn directive(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: as above
    unsafe {
        let mcf = &mut *(conf as *mut crate::certs::MainConf);
        if !mcf.waf.is_null() {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let v = (*(*cf).args).elts as *mut ngx_str_t;
        let path = str_of(&*v.add(1)).to_vec();
        if path.first() != Some(&b'/') {
            return c"needs an absolute path".as_ptr() as *mut c_char;
        }
        let p = String::from_utf8_lossy(&path).into_owned();
        let set = match std::fs::metadata(&p) {
            Ok(m) if m.len() > MAX_FILE => RuleSet::failed(format!("larger than {MAX_FILE} bytes")),
            Ok(_) => match std::fs::read(&p) {
                Ok(b) => RuleSet::load(&b),
                Err(e) => RuleSet::failed(format!("unreadable: {e}")),
            },
            Err(e) => RuleSet::failed(format!("unreadable: {e}")),
        };
        // warn, always: nginx copies only warn and above to the stderr of
        // `cfm-edge -t`, where CFM's `cfm edge waf on` reads this line; one
        // line per configuration load
        let level = NGX_LOG_WARN;
        ngx_log_error!(
            level,
            (*cf).log,
            "ngx_cfm: cfm_waf_rules {}: {}",
            cfm_waf::escape(&path),
            set.summary()
        );
        let cln = ngx_pool_cleanup_add((*cf).pool, 0);
        if cln.is_null() {
            return c"out of memory".as_ptr() as *mut c_char;
        }
        let b = Box::into_raw(Box::new(set));
        (*cln).data = b as *mut c_void;
        (*cln).handler = Some(set_drop);
        mcf.waf = b;
        ANY.store(true, Ordering::Relaxed);
        ptr::null_mut()
    }
}

/// The set of a configuration, if it has the directive and loaded a rule.
pub fn active(mcf: Option<&crate::certs::MainConf>) -> Option<&'static RuleSet> {
    let m = mcf?;
    if m.waf.is_null() {
        return None;
    }
    // SAFETY: the set lives with its cycle's pool, which outlives every
    // request and worker of that cycle
    let s = unsafe { &*m.waf };
    if s.rules.is_empty() { None } else { Some(s) }
}

/// In a worker: remember its own set for `cfm_waf_loaded_v1`.
pub fn init_worker(mcf: Option<&crate::certs::MainConf>) {
    let p = mcf.map(|m| m.waf).unwrap_or(ptr::null_mut());
    WORKER_SET.store(p, Ordering::Relaxed);
}

/// The status of a body for the `body_status` target.
pub fn status_of(facts: Option<&cfm_body::Facts>) -> BodyStatus {
    match facts {
        None => BodyStatus::Unparsed,
        Some(f) if f.no_boundary || f.garbled => BodyStatus::Malformed,
        Some(_) => BodyStatus::Ok,
    }
}

/// `$cfm_waf_hits` for a request whose body was read whole.
///
/// # Safety
/// `r` is a live main request.
pub unsafe fn line(
    set: &RuleSet,
    r: *mut ngx_http_request_t,
    head: &[u8],
    st: BodyStatus,
) -> Vec<u8> {
    // SAFETY: the request's method and its header list, alive with it
    unsafe {
        let method = str_of(&(*r).method_name);
        let mut hs: Vec<(&[u8], &[u8])> = Vec::new();
        let mut part = &raw const (*r).headers_in.headers.part;
        while !part.is_null() {
            let elts = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts {
                let h = &*elts.add(i);
                if h.hash == 0 {
                    continue; // a header nginx removed
                }
                hs.push((str_of(&h.key), str_of(&h.value)));
            }
            part = (*part).next;
        }
        let req = Request {
            method,
            headers: &hs,
            raw_head: head,
            body_status: st,
        };
        set.line(&req).into_bytes()
    }
}

/// The engine's version: a binary that has this symbol runs the native WAF
/// engine (CFM's guards read it with `debug/elf`, the Lua through its FFI).
/// Exported (`-Wl,-E`); `smoke.sh` and `%check` check it.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_waf_v1() -> c_int {
    cfm_waf::ENGINE as c_int
}

/// Whether this worker's own set is `set` (the 12 hex digits of a
/// `$cfm_waf_hits` line) and loaded rule `id`: 1 yes; 0 no, another set,
/// without `cfm_waf_rules`, or outside a worker. A hit is trusted only for a
/// rule this answers 1 for; otherwise the Lua twin decides.
///
/// # Safety
/// `set` must point to `set_len` readable bytes (or be null with 0). To be
/// called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_loaded_v1(set: *const u8, set_len: usize, id: u32) -> c_int {
    let w = WORKER_SET.load(Ordering::Relaxed);
    if w.is_null() || set.is_null() || set_len != 12 {
        return 0;
    }
    // SAFETY: the caller's bytes; the worker's set lives with its cycle
    let (want, s) = unsafe { (core::slice::from_raw_parts(set, set_len), &*w) };
    c_int::from(s.set_id().as_bytes() == want && s.is_loaded(id))
}
