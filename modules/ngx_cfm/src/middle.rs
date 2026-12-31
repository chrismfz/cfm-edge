//! `cfm_middle $mode;` (http block): at the end of a request, where cfm-edge would have sent it (`cfm_flow::middle`) next to where CFM's `cfm.lua` did
//! (NATIVE-FLOW.md, step 5.3). It changes nothing for anybody. `$mode` is by host, from a `map`: `compare`, or anything else for no.
//!
//! `$cfm_middle` is the configuration's (`set $cfm_middle "";`). [`begin`] puts there what needs no waiting to be known, for a request that goes on from
//! `cfm_flow front`; `cfm.lua` puts what it learns behind it; the log phase reads it. It has no text of the client's, so the log line has it whole.

use core::ffi::{c_char, c_void};
use core::fmt::Write;
use core::ptr;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use cfm_clear::{Bound, Verdict};
use cfm_flow::middle::{Held, learnt};
use cfm_tables::{Answer, Mode, address};
use cfm_waf::sha256::digest;
use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_WARN, ngx_array_push, ngx_command_t, ngx_conf_t, ngx_http_handler_pt, ngx_http_phases_NGX_HTTP_LOG_PHASE, ngx_http_request_t, ngx_int_t,
    ngx_str_t, ngx_table_elt_t, ngx_time,
};
use ngx::http::{HttpModuleMainConf, NgxHttpCoreModule};
use ngx::ngx_log_error;

use crate::Module;
use crate::flow::{self, var};
use crate::shared::str_of;

/// The client went away before there was an answer: `cfm.lua` may not have been through.
const GONE: u16 = 499;

#[derive(Clone, Copy)]
pub struct Conf {
    mode: ngx_int_t,
    at: ngx_int_t,
}

impl Default for Conf {
    fn default() -> Self {
        Conf { mode: -1, at: -1 }
    }
}

impl Conf {
    pub fn is(&self) -> bool {
        self.at >= 0
    }
}

static ON: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// when it was last said that two ends differ
    static SAID: Cell<i64> = const { Cell::new(0) };
}

/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    let no = |why: &'static core::ffi::CStr| why.as_ptr() as *mut c_char;
    // SAFETY: as above; one argument
    unsafe {
        let c = &mut (*(conf as *mut crate::certs::MainConf)).middle;
        if c.is() {
            return no(c"is duplicate");
        }
        let v = *((*(*cf).args).elts as *const ngx_str_t).add(1);
        if v.len < 2 || !str_of(&v).starts_with(b"$") {
            return no(c"takes a variable");
        }
        let index = |mut name: ngx_str_t| ngx::ffi::ngx_http_get_variable_index(cf, &mut name);
        let mode = index(ngx_str_t { len: v.len - 1, data: v.data.add(1) });
        let at = index(ngx::ngx_string!("cfm_middle"));
        if mode < 0 || at < 0 {
            return no(c"no room for its variables");
        }
        *c = Conf { mode, at };
    }
    ptr::null_mut()
}

/// The handler, where the configuration has the directive. False: no memory.
///
/// # Safety
/// `cf` is the http block being finished.
pub unsafe fn install(cf: *mut ngx_conf_t) -> bool {
    // SAFETY: as above
    unsafe {
        let Some(core) = NgxHttpCoreModule::main_conf_mut(&*cf) else { return false };
        let h = ngx_array_push(&mut core.phases[ngx_http_phases_NGX_HTTP_LOG_PHASE as usize].handlers) as *mut ngx_http_handler_pt;
        if h.is_null() {
            return false;
        }
        *h = Some(phase);
    }
    true
}

pub fn init_worker(c: &Conf) {
    ON.store(c.is(), Relaxed);
}

pub fn on() -> bool {
    ON.load(Relaxed)
}

/// Is a request of this host cfm-edge's to its end, where it can be (`on`)?
///
/// # Safety
/// `r` is live.
pub unsafe fn whole(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe { Module::main_conf(&*r).map(|m| m.middle).filter(Conf::is).is_some_and(|c| flow::indexed(r, c.mode) == b"on") }
}

/// The front is through with a request, and it goes on to `cfm.lua`.
///
/// # Safety
/// `r` is live, in this module's access handler; `floor`: a fingerprint's policy wants a challenge.
pub unsafe fn begin(r: *mut ngx_http_request_t, floor: bool) {
    // SAFETY: as above
    unsafe {
        let Some(c) = Module::main_conf(&*r).map(|m| m.middle).filter(Conf::is) else { return };
        if !matches!(flow::indexed(r, c.mode), b"compare" | b"on") {
            return;
        }
        // (a panic here is nobody's trouble: there is nothing to compare then)
        let Ok(text) = catch_unwind(AssertUnwindSafe(|| facts(r, floor))) else { return };
        if let Some(t) = flow::keep(r, &[text.as_bytes()]) {
            flow::set(r, c.at, t);
        }
    }
}

/// # Safety
/// As [`begin`]'s.
unsafe fn facts(r: *mut ngx_http_request_t, floor: bool) -> String {
    let bit = |b: bool| u8::from(b);
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        let ip = str_of(&(*(*r).connection).addr_text);
        let now = ngx_time() as i64;
        let mut o = format!("e F{} f{}", bit(var(r, "cfm_force_challenge") == b"1"), bit(floor));
        // without the daemon's token nobody can say
        crate::ask::with_token(|secret| {
            let b = Bound { ip, host: var(r, "host"), scope: b"web", secret };
            let good = cfm_clear::check(var(r, "cookie_cfm_clearance"), &b, now, &digest) == Verdict::Ok;
            let _ = write!(o, " C{}", bit(good));
            if let (true, Some(t), Some(ip)) = (good, crate::tables::tables(), address(ip)) {
                match t.revoked(ip, now) {
                    Answer::Yes { mode: Mode::Enforce, .. } => o.push_str(" R1"),
                    Answer::No | Answer::Yes { .. } => o.push_str(" R0"),
                    _ => (),
                }
            }
        });
        let ours = var(r, "cfm_geo_native") == b"on";
        let cc = if ours { <[u8; 2]>::try_from(var(r, "cfm_geo_cc")).ok().filter(|c| c.iter().all(u8::is_ascii_alphabetic)) } else { None };
        let asn = if ours { crate::geo::asn_of(r).flatten().map(|(n, _)| n) } else { None };
        if let (Some(t), Some(ip)) = (crate::tables::tables(), address(ip)) {
            match t.denied(ip, cc, asn, now) {
                Answer::Yes { mode: Mode::Enforce, .. } => o.push_str(" D1"),
                Answer::No | Answer::Yes { .. } => o.push_str(" D0"),
                _ => (),
            }
        }
        o
    }
}

/// The first header of the answer with this name: what was there before the site's own.
///
/// # Safety
/// `r` is live.
unsafe fn sent<'a>(r: *mut ngx_http_request_t, name: &[u8]) -> &'a [u8] {
    // SAFETY: as above; nginx's list, parts of `nelts` elements each, a `hash` of 0 for one that was taken out
    unsafe {
        let mut part: *const _ = &raw const (*r).headers_out.headers.part;
        while !part.is_null() {
            let all = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts as usize {
                let h = &*all.add(i);
                if h.hash != 0 && str_of(&h.key).eq_ignore_ascii_case(name) {
                    return str_of(&*(&raw const h.value));
                }
            }
            part = (*part).next;
        }
        &[]
    }
}

unsafe extern "C" fn phase(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls it with a request that is over, its memory still there
    unsafe {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let Some(c) = Module::main_conf(&*r).map(|m| m.middle).filter(Conf::is) else { return };
            // (its slot: nginx warns of one that was never set, as on the panel's ports or for a line it cannot read)
            let v = (*r).variables.add(c.at as usize);
            if (*v).valid() == 0 {
                return;
            }
            let text = flow::text(v);
            let status = (*r).headers_out.status as u16;
            if text.is_empty() || status == GONE || r != (*r).main {
                return;
            }
            let (action, up) = (sent(r, b"X-CFM-Action"), var(r, "cfm_upstream"));
            let held = learnt(text).map(|l| l.hold(action, up, status));
            if held == Some(Held::Cut) {
                return;
            }
            flow::held(&held);
            if held == Some(Held::Same) {
                return;
            }
            let now = ngx_time() as i64;
            if SAID.replace(now) != now {
                let show = crate::shared::safe;
                ngx_log_error!(
                    NGX_LOG_WARN,
                    (*(*r).connection).log,
                    "[cfm] middle_differ {:?} by=[{}] was=[{} {} {}]",
                    held.unwrap_or(Held::Fact("words")),
                    show(text),
                    show(action),
                    show(up),
                    status
                );
            }
        }));
    }
    Status::NGX_DECLINED.into()
}
