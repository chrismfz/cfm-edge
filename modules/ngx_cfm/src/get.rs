//! A request without a body from the first step to the last (NATIVE-FLOW.md, step 5.4): on a host whose `$mode` of `cfm_middle` is `on`, a
//! GET or HEAD that `cfm_flow front` lets go on does not go to `cfm.lua`. The order and the ends are `cfm_flow::middle`'s, which step 5.3
//! compares with `cfm.lua`'s; here is what it asks for, and the doing.
//!
//! Left to `cfm.lua`, whole, and before anything is counted: a form that comes back (`cfm_rt`), a crawler that a lockdown holds, a client
//! whose clearance was taken back, a cleared one while there may be a deny that is not known here, a WAF test address, a host of cPanel's
//! own services, and every request while a list or a switch is not there. And one with a hit of the WAF,
//! with its verdict (verdict.rs), but where the mode is `all`: then it is done here too (hit.rs).
//!
//! While the daemon is asked the handler has returned `NGX_AGAIN`; its answer runs the request's phases on, which come back here ([`again`]).

use core::ffi::c_void;
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use cfm_clear::{Bound, Verdict};
use cfm_flow::answer::{self, Throttle, WINDOW, Whole};
use cfm_flow::middle::{Ask, End, Known, Next, Waf, WafAct, Where, next, refused};
use cfm_tables::{Answer, Mode, address};
use cfm_waf::sha256::digest;
use ngx::core::Status;
use ngx::ffi::{
    NGX_AGAIN, NGX_HTTP_FORBIDDEN, NGX_HTTP_MOVED_PERMANENTLY, NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_del_timer, ngx_event_t, ngx_handle_read_event, ngx_http_block_reading,
    ngx_http_core_run_phases, ngx_http_finalize_request, ngx_http_request_t, ngx_http_run_posted_requests, ngx_http_test_reading, ngx_int_t,
    ngx_pool_cleanup_add, ngx_time,
};
use ngx::ngx_log_error;

use crate::ask::Got;
use crate::flow::{self, Left, var};
use crate::hit::Doing;
use crate::shared::{safe, str_of};
use crate::verdict::{Said, verdict};
use crate::waf_judge::Decision;

/// A request that is on its way here. In its pool, the data of a clean-up.
struct State {
    /// runs when the daemon has answered
    ev: ngx_event_t,
    r: *mut ngx_http_request_t,
    vars: flow::Vars,
    known: Known,
    /// the question's id
    id: u64,
    waits: bool,
    /// the WAF's, or something of it for the log
    hit: Option<Box<Doing>>,
}

/// The request ends, whatever became of it.
unsafe extern "C" fn over(data: *mut c_void) {
    // SAFETY: the pool runs it once, its memory still there
    unsafe {
        let s = data as *mut State;
        if (*s).ev.timer_set() != 0 {
            ngx_del_timer(&raw mut (*s).ev);
        }
        drop((*s).hit.take());
    }
}

/// # Safety
/// `r` is live.
unsafe fn state(r: *mut ngx_http_request_t) -> *mut State {
    // SAFETY: as above; nginx's list of clean-ups
    unsafe {
        let mut c = (*(*r).pool).cleanup;
        while !c.is_null() {
            let ours: unsafe extern "C" fn(*mut c_void) = over;
            if (*c).handler.is_some_and(|h| ptr::fn_addr_eq(h, ours)) {
                return (*c).data as *mut State;
            }
            c = (*c).next;
        }
        ptr::null_mut()
    }
}

/// The phases run again: is it one that waits, or waited? None: it is new here.
///
/// # Safety
/// `r` is live, in this module's access handler.
pub unsafe fn again(r: *mut ngx_http_request_t) -> Option<ngx_int_t> {
    // SAFETY: as above
    unsafe {
        let s = state(r);
        // (one that has its answer goes on; one that is through and comes by again, by a named location, is new)
        if s.is_null() || (*s).id == 0 {
            return None;
        }
        if (*s).waits {
            return Some(NGX_AGAIN as ngx_int_t);
        }
        Some(guarded(r, || on(s)))
    }
}

/// None: the request is `cfm.lua`'s.
///
/// # Safety
/// `r` is live, in this module's access handler, new here; `floor`: a fingerprint's policy wants a challenge; `hits`: one of the WAF is done here.
pub unsafe fn begin(r: *mut ngx_http_request_t, vars: &flow::Vars, floor: bool, hits: bool) -> Option<ngx_int_t> {
    // SAFETY: as above
    unsafe {
        let (known, hit) = match catch_unwind(AssertUnwindSafe(|| facts(r, floor, hits))) {
            Ok(Ok(k)) => k,
            Ok(Err(why)) => {
                flow::left(why);
                return None;
            }
            // (nothing was decided: `cfm.lua` has it, as where the front fails)
            Err(_) => {
                flow::front_failed();
                ngx_log_error!(NGX_LOG_ERR, (*(*r).connection).log, "ngx_cfm: cfm_flow failed on a request, which goes to cfm.lua");
                return None;
            }
        };
        let c = ngx_pool_cleanup_add((*r).pool, size_of::<State>());
        if c.is_null() {
            flow::left(Left::NoMemory);
            return None;
        }
        let s = (*c).data as *mut State;
        // SAFETY: room for one; an event of zeros is one that waits for nothing
        ptr::write(s, State { ev: core::mem::zeroed(), r, vars: *vars, known, id: 0, waits: false, hit });
        (*s).ev.data = s.cast();
        (*s).ev.handler = Some(answered);
        (*s).ev.log = (*(*r).connection).log;
        (*c).handler = Some(over);
        Some(guarded(r, || on(s)))
    }
}

/// What nginx calls must not unwind into it. A fault in the flow lets the request pass, with an alarm, but for one that was already to be refused (NATIVE-FLOW.md).
///
/// # Safety
/// As [`again`]'s.
unsafe fn guarded(r: *mut ngx_http_request_t, f: impl FnOnce() -> ngx_int_t) -> ngx_int_t {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(_) => {
            flow::get(flow::GET_FAILED);
            // SAFETY: as above
            unsafe {
                let (s, log) = (state(r), (*(*r).connection).log);
                // what was known of it may be what fails
                let refused = if s.is_null() { None } else { catch_unwind(AssertUnwindSafe(|| refused(&(*s).known))).ok().flatten() };
                if let Some(e) = refused {
                    flow::get(flow::GET_FAILED_REFUSED);
                    ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: a request's way failed, and it is refused, as it was to be");
                    (*s).id = 0;
                    flow::set(r, (*s).vars[flow::UPSTREAM], e.up.as_bytes());
                    flow::set(r, (*s).vars[flow::PASS], b"");
                    return flow::refuse(r, NGX_HTTP_FORBIDDEN, &[("X-CFM-Action", "x-cfm-action", e.action.as_bytes())]);
                }
                ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: a request's way failed, and it passes");
                if s.is_null() || !flow::to_site(r, &(*s).vars) {
                    return Status::NGX_ERROR.into();
                }
                (*s).id = 0;
                flow::end_phase(r)
            }
        }
    }
}

/// May it have a body? What the WAF is asked about, and what is held against `cfm.lua`'s, has none.
///
/// # Safety
/// `r` is live.
pub unsafe fn body(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        // (one that names a body's type has the engine read more of the query)
        // (HTTP/2 and 3 need name no length: nginx says `chunked` of a body that is still to come)
        (*r).headers_in.chunked() != 0
            || !matches!(var(r, "http_content_length"), b"" | b"0")
            || !var(r, "http_transfer_encoding").is_empty()
            || !var(r, "http_content_type").is_empty()
    }
}

/// What needs no waiting. An error: `cfm.lua` has it from here.
///
/// # Safety
/// As [`begin`]'s.
unsafe fn facts(r: *mut ngx_http_request_t, floor: bool, hits: bool) -> Result<(Known, Option<Box<Doing>>), Left> {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        let method = str_of(&(*r).method_name);
        if body(r) || !matches!(method, b"GET" | b"HEAD") {
            return Err(Left::Body);
        }
        if !var(r, "arg_cfm_rt").is_empty() {
            return Err(Left::Form);
        }
        if crate::cache::unknown(r) {
            return Err(Left::Pages);
        }
        let (node, addr) = (crate::node::held().ok_or(Left::Switches)?, str_of(&(*(*r).connection).addr_text));
        let switches = node.whole().ok_or(Left::Switches)?;
        // (a socket's client has none)
        let ip = address(addr).ok_or(Left::Lists)?;
        if node.tests(ip) {
            return Err(Left::Test);
        }
        let (t, now) = (crate::tables::tables().ok_or(Left::Lists)?, ngx_time() as i64);
        let mut known = Known { policies: switches.policies, floor, forced: var(r, "cfm_force_challenge") == b"1", ..Known::default() };
        let mut asked = false;
        crate::ask::with_token(|secret| {
            asked = true;
            let b = Bound { ip: addr, host: var(r, "host"), scope: b"web", secret };
            known.cleared = cfm_clear::check(var(r, "cookie_cfm_clearance"), &b, now, &digest) == Verdict::Ok;
        });
        if !asked {
            return Err(Left::Token);
        }
        if known.cleared && !matches!(t.revoked(ip, now), Answer::No | Answer::Yes { mode: Mode::Log, .. }) {
            return Err(Left::Revoked);
        }
        // (with FP_POLICY = 0 the question has no fingerprint in it, which cfm-edge would say)
        if !switches.policies {
            return Err(Left::Policies);
        }
        {
            let ours = var(r, "cfm_geo_native") == b"on";
            let cc = if ours { <[u8; 2]>::try_from(var(r, "cfm_geo_cc")).ok().filter(|c| c.iter().all(u8::is_ascii_alphabetic)) } else { None };
            let asn = if ours { crate::geo::asn_of(r).flatten().map(|(n, _)| n) } else { None };
            known.denied = Some(match t.denied(ip, cc, asn, now) {
                Answer::Yes { mode: Mode::Enforce, .. } => true,
                Answer::No => false,
                // the daemon knows, or decides (`EDGE_CLIENT_DENY = log`): it is asked about one that is not cleared anyway
                _ if known.cleared => return Err(Left::Deny),
                _ => false,
            });
        }
        // before the WAF looks, which counts logins: a request is not handed over after that
        if !known.cleared && !known.forced && known.denied != Some(true) && !crate::ask::room() {
            return Err(Left::Busy);
        }
        let (mut out, mut hit) = (Decision::empty(), None);
        known.waf = Some(match verdict(r, &mut out)? {
            Said::Off => Waf::Off,
            Said::Excluded => Waf::Excluded,
            Said::Clean => {
                flow::seen(var(r, "host"));
                Waf::Clean
            }
            Said::Hit => {
                let h = if hits { Doing::of(r, known.cleared) } else { None }.ok_or(Left::Hit)?;
                if !h.room() {
                    return Err(Left::Busy);
                }
                flow::seen(var(r, "host"));
                let waf = h.waf();
                hit = Some(Box::new(h));
                waf
            }
            Said::None => return Err(Left::Verdict),
        });
        // nothing to scan, and nothing to keep
        (known.infected, known.kept) = (Some(false), Some(false));
        Ok((known, hit))
    }
}

/// The daemon has answered, or will not: the phases go on.
unsafe extern "C" fn answered(ev: *mut ngx_event_t) {
    // SAFETY: the event of a live request: `over` takes it back
    unsafe {
        let s = (*ev).data as *mut State;
        let r = (*s).r;
        let c = (*r).connection;
        // (it went on without: this one is late)
        if !(*s).waits {
            return;
        }
        (*s).waits = false;
        if ngx_handle_read_event((*c).read, 0) != Status::NGX_OK.into() {
            ngx_http_finalize_request(r, Status::NGX_ERROR.into());
        } else {
            (*r).read_event_handler = Some(ngx_http_block_reading);
            (*r).write_event_handler = Some(ngx_http_core_run_phases);
            ngx_http_core_run_phases(r);
        }
        ngx_http_run_posted_requests(c);
    }
}

/// The request waits for this question, or for the daemon to have heard something.
///
/// # Safety
/// As [`on`]'s.
unsafe fn waits(s: *mut State, id: u64) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        let r = (*s).r;
        ((*s).id, (*s).waits) = (id, true);
        // its own time too: it keeps a worker that is to end until it is through, and none waits for good
        ngx_add_timer(&raw mut (*s).ev, crate::ask::patience());
        // (a client that goes away meanwhile is noticed)
        (*r).read_event_handler = Some(ngx_http_test_reading);
        (*r).write_event_handler = Some(ngx_http_core_run_phases);
        if ngx_handle_read_event((*(*r).connection).read, 0) != Status::NGX_OK.into() {
            return Status::NGX_ERROR.into();
        }
        NGX_AGAIN as ngx_int_t
    }
}

/// As far as it goes: to its end, or until it has to wait.
///
/// # Safety
/// `s` is a live request's, in this module's access handler.
unsafe fn on(s: *mut State) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        let r = (*s).r;
        let mut said = Whole::default();
        let mut kept = false;
        #[cfg(feature = "faults")]
        if !var(r, "arg_cfm_fault").is_empty() {
            panic!("a fault that was asked for");
        }
        // first what follows from a hit, whatever the end is
        if let Some(h) = (*s).hit.as_mut().filter(|h| !h.done()) {
            // (it waited for the daemon to have the mark)
            if (*s).id != 0 && !crate::ask::heard((*s).id) {
                flow::hit(flow::HIT_UNTOLD);
            }
            if let Some(id) = h.go(r, &raw mut (*s).ev) {
                return waits(s, id);
            }
            (*s).id = 0;
        }
        loop {
            let ask = match next(&(*s).known) {
                Next::End(e) => {
                    (*s).id = 0;
                    return end(s, &e, &said, kept);
                }
                Next::Ask(a) => a,
            };
            match ask {
                Ask::Decision => {
                    if (*s).id == 0 {
                        match crate::ask::ask(r, &raw mut (*s).ev) {
                            Some((id, true)) => (*s).id = id,
                            Some((id, false)) => return waits(s, id),
                            // (no memory)
                            None => {
                                flow::left(Left::NoMemory);
                                return Status::NGX_DECLINED.into();
                            }
                        }
                    }
                    // no answer: it passes, as `cfm.lua` has it (cfm_ask counts and says so)
                    match crate::ask::answer((*s).id) {
                        Got::Answer(body, from) => {
                            kept = from;
                            said = answer::read(&body, var(r, "host"), from).unwrap_or_default();
                        }
                        Got::None => (),
                        // (there was room when it began: rare)
                        Got::NotAsked => {
                            flow::left(Left::Busy);
                            (*s).id = 0;
                            return Status::NGX_DECLINED.into();
                        }
                    }
                    (*s).known.decision = Some(said.decision);
                }
                Ask::Wait => (*s).known.wait = Some(said.throttle.as_ref().map_or(0, |t| wait(r, t))),
                // (all of these are known from the start)
                Ask::Waf | Ask::Spared | Ask::Scan | Ask::Denied | Ask::Keep => panic!("{ask:?}"),
            }
        }
    }
}

/// Seconds that a rule's throttle has it wait; 0: none, or nothing counts.
///
/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn wait(r: *mut ngx_http_request_t, t: &Throttle) -> u32 {
    // SAFETY: as above; the bytes of slices that live through the call
    unsafe {
        let addr = str_of(&(*(*r).connection).addr_text);
        let client = address(addr).and_then(|ip| cfm_tables::client(ip, crate::tables::tables()));
        let (what, who, limit) = match t {
            Throttle::All { what, limit } => (what, &b""[..], *limit),
            Throttle::Each { what, limit } => (what, client.as_deref().map_or(addr, str::as_bytes), *limit),
        };
        crate::waf_rate::cfm_throttle_v1(what.as_ptr(), what.len(), who.as_ptr(), who.len(), limit, WINDOW * 1000).max(0) as u32
    }
}

/// # Safety
/// As [`on`]'s.
unsafe fn end(s: *mut State, e: &End, said: &Whole, kept: bool) -> ngx_int_t {
    // SAFETY: as above; what is set is static, or in the request's pool
    unsafe {
        let (r, vars) = ((*s).r, &(*s).vars);
        let log = (*(*r).connection).log;
        let (addr, host) = (str_of(&(*(*r).connection).addr_text), var(r, "host"));
        let who = || format!("ip={} host={}", safe(addr), safe(host));
        let cache = if kept { " cache=1" } else { "" };
        let rule = || if said.rule.is_empty() { String::new() } else { format!(" rule_id={}", safe(&said.rule)) };
        flow::get(match e.to {
            Where::Site { .. } => flow::GET_SITE,
            Where::Refused(_) | Where::WithoutCart => flow::GET_REFUSED,
            _ => flow::GET_CHALLENGE,
        });
        let action = ("X-CFM-Action", "x-cfm-action", e.action.as_bytes());
        // the WAF's own end: its line is in the log
        let by_waf = e.observe || matches!((*s).known.waf, Some(Waf::Hit(h)) if h.act != WafAct::Logonly);
        match e.to {
            Where::Site { page } => {
                if e.refresh {
                    crate::clear::refresh(r);
                }
                flow::header(r, action.0, action.2, action.1);
                if !flow::to_site(r, vars) {
                    return Status::NGX_ERROR.into();
                }
                if !page {
                    // what the WAF has something against comes from no cache, and goes into none
                    crate::cache::flagged(r);
                    return flow::end_phase(r);
                }
                match crate::cache::way(r, e.refresh) {
                    Some(to) => {
                        flow::get(flow::GET_PAGE);
                        flow::go_on_in(r, to)
                    }
                    None => flow::end_phase(r),
                }
            }
            Where::Challenge => {
                flow::header(r, action.0, action.2, action.1);
                if e.action == "challenge_forced" {
                    (*r).headers_out.cache_control = flow::header(r, "Cache-Control", b"no-store", "cache-control");
                }
                flow::set(r, vars[flow::UPSTREAM], e.up.as_bytes());
                flow::set(r, vars[flow::PASS], b"http://cfm_challenge");
                if by_waf {
                    return flow::end_phase(r);
                }
                ngx_log_error!(NGX_LOG_INFO, log, "[cfm] {} {}{}", e.action, who(), cache);
                flow::end_phase(r)
            }
            Where::Refused(429) => {
                let secs = (*s).known.wait.unwrap_or(1).to_string();
                ngx_log_error!(NGX_LOG_WARN, log, "[cfm] throttle {}{}", who(), rule());
                flow::refuse(r, 429, &[action, ("Retry-After", "retry-after", secs.as_bytes())])
            }
            Where::Refused(code) => {
                flow::set(r, vars[flow::UPSTREAM], e.up.as_bytes());
                flow::set(r, vars[flow::PASS], b"");
                if by_waf {
                    return flow::refuse(r, code.into(), &[action]);
                }
                let by = match (e.action, (*s).known.denied) {
                    ("policy_deny", _) => " cleared=1".into(),
                    (_, Some(true)) => " policy_deny=edge".into(),
                    _ => format!("{cache}{}", rule()),
                };
                ngx_log_error!(NGX_LOG_WARN, log, "[cfm] {} {}{}", e.action, who(), by);
                flow::refuse(r, code.into(), &[action])
            }
            Where::WithoutCart => {
                flow::header(r, action.0, action.2, action.1);
                (*r).headers_out.cache_control = flow::header(r, "Cache-Control", b"no-store", "cache-control");
                flow::header(r, "Vary", b"User-Agent", "vary");
                // (not as nginx's own `headers_out.location`, which it would make a whole URL of: as lua-nginx-module's `ngx.redirect`)
                if flow::header(r, "Location", &Doing::to(r), "location").is_null() {
                    return Status::NGX_ERROR.into();
                }
                flow::set(r, vars[flow::UPSTREAM], e.up.as_bytes());
                flow::set(r, vars[flow::PASS], b"");
                NGX_HTTP_MOVED_PERMANENTLY as ngx_int_t
            }
            // a form's: it has a body, and does not get here
            Where::Kept => panic!("{:?}", e.to),
        }
    }
}
