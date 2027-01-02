//! A request from the first step to the last (NATIVE-FLOW.md, steps 5.4 to 5.6): on a host whose `$mode` of `cfm_middle` is `on`, a
//! GET or HEAD without a body that `cfm_flow front` lets go on does not go to `cfm.lua`; where it is `whole`, one with a body, or of another method, neither. The order and the ends are `cfm_flow::middle`'s, which step 5.3
//! compares with `cfm.lua`'s; here is what it asks for, and the doing.
//!
//! Left to `cfm.lua`, whole, and before anything is counted: a form that comes back (`cfm_rt`) and is not for `whole`, a crawler that a lockdown holds, a client
//! whose clearance was taken back, a cleared one while there may be a deny that is not known here, a WAF test address, a host of cPanel's
//! own services, and every request while a list or a switch is not there. And one with a hit of the WAF,
//! with its verdict (verdict.rs), but where the mode is `all` or `whole`: then it is done here too (hit.rs).
//!
//! While the daemon is asked the handler has returned `NGX_AGAIN`; its answer runs the request's phases on, which come back here ([`again`]).

use core::ffi::c_void;
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use cfm_clear::{Bound, Verdict};
use cfm_flow::answer::{self, Throttle, WINDOW, Whole as Word};
use cfm_flow::middle::{Ask, End, Known, Next, Waf, WafAct, Where, next, refused};
use cfm_tables::{Answer, Mode, address};
use cfm_waf::sha256::digest;
use ngx::core::Status;
use ngx::ffi::{
    NGX_AGAIN, NGX_HTTP_FORBIDDEN, NGX_HTTP_MOVED_PERMANENTLY, NGX_HTTP_SEE_OTHER, NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_del_timer, ngx_event_t, ngx_handle_read_event, ngx_http_block_reading,
    ngx_http_core_run_phases, ngx_http_finalize_request, ngx_http_request_t, ngx_http_run_posted_requests, ngx_http_test_reading, ngx_int_t, ngx_msec_t,
    ngx_pool_cleanup_add, ngx_time,
};
use ngx::ngx_log_error;

use crate::ask::{Got, Scanned};
use crate::flow::{self, Left, var};
use crate::hit::Doing;
use crate::shared::{safe, str_of};
use crate::middle::Whole;
use crate::uploads::Seen;
use crate::verdict::{Before, Body, Runs, Said, verdict};
use crate::waf_judge::Decision;

/// How far it is. Each step is done once, but for what it waits for.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// a GET that names a form, which waited for its visitor
    Back,
    /// the body, where it is read for the WAF
    Body,
    Waf,
    /// an upload, which ClamAV is to see
    Scan,
    /// what follows from a hit
    Hit,
    /// the rest, in the order of `cfm_flow::middle`
    End,
    /// it is through, or `cfm.lua`'s
    Over,
}

#[derive(Clone, Copy, PartialEq)]
enum Reading {
    No,
    /// nginx is being asked for it
    Asked,
    /// it comes in, and the handler has returned
    Waits,
}

/// A request that is on its way here. In its pool, the data of a clean-up.
struct State {
    /// runs when the daemon has answered
    ev: ngx_event_t,
    r: *mut ngx_http_request_t,
    vars: flow::Vars,
    known: Known,
    /// which requests are done here
    whole: Whole,
    at: At,
    /// how the WAF looks at it; None: it does not
    runs: Option<Runs>,
    reading: Reading,
    /// the WAF gets what was read: it may have been read for something else
    seen: bool,
    /// the question's id
    id: u64,
    waits: bool,
    /// the WAF's, or something of it for the log
    hit: Option<Box<Doing>>,
    /// the scan that its visitor waits for: a file of ours, which is the daemon's once that has the question
    copied: Option<PathBuf>,
    /// what ClamAV found
    found: Vec<u8>,
    /// of a POST that is kept
    token: String,
    /// the daemon's decision, and whether it was a kept one
    said: Word,
    kept: bool,
    /// its visitor waits for the scan of its upload
    inline: bool,
    /// it has a place for its question to the daemon (`ask::hold`), one for the scan of its upload, and room for what its hit tells
    held: bool,
    held_scan: bool,
    held_told: Option<(bool, usize)>,
    /// it waited for something after its form was kept
    slept: bool,
    /// it waited for its body, a scan or a mark: what is armed or taken back meanwhile is looked at anew
    stale: bool,
    floor: bool,
}

impl State {
    /// A place for its question, and for a scan that its visitor waits for: what it does after this cannot be done twice, and it waits meanwhile, where others take what
    /// is free. False: there is none.
    fn hold(&mut self, scan: bool) -> bool {
        // (a deny may be over by the time that counts)
        let asks = !self.known.cleared && !self.known.forced;
        self.held = self.held || asks && crate::ask::hold();
        self.held_scan = self.held_scan || scan && crate::ask::can_scan() && crate::ask::hold();
        (self.held || !asks) && (self.held_scan || !scan)
    }

    /// Its places are free again.
    fn let_go(&mut self) {
        self.let_go_ask();
        self.let_go_scan();
        self.let_go_told();
    }

    fn let_go_ask(&mut self) {
        if core::mem::take(&mut self.held) {
            crate::ask::let_go();
        }
    }

    fn let_go_scan(&mut self) {
        if core::mem::take(&mut self.held_scan) {
            crate::ask::let_go();
        }
    }

    fn let_go_told(&mut self) {
        if let Some((mark, more)) = self.held_told.take() {
            crate::ask::let_go_told(mark, more);
        }
    }
}

/// The request ends, whatever became of it.
unsafe extern "C" fn over(data: *mut c_void) {
    // SAFETY: the pool runs it once, its memory still there
    unsafe {
        let s = data as *mut State;
        if (*s).ev.timer_set() != 0 {
            ngx_del_timer(&raw mut (*s).ev);
        }
        (*s).let_go();
        ptr::drop_in_place(s);
    }
}

/// Was it here, and is `cfm.lua`'s now? Then its body may have been read for more than that asks.
///
/// # Safety
/// `r` is live.
pub unsafe fn had(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe { !state(r).is_null() }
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
        if s.is_null() || (*s).at == At::Over {
            return None;
        }
        if (*s).waits {
            return Some(NGX_AGAIN as ngx_int_t);
        }
        // While a body is read nginx runs no phases, and `has_read` says when it is there. It ended the reading itself (too long, not as it has to be), and an
        // `error_page` leads on to here: this is another request now, as where the body was refused before it was read.
        if (*s).reading == Reading::Waits {
            ((*s).reading, (*s).at) = (Reading::No, At::Over);
            (*s).let_go();
            return None;
        }
        (*s).stale = true;
        Some(guarded(r, || on(s)))
    }
}

/// None: the request is `cfm.lua`'s.
///
/// # Safety
/// `r` is live, in this module's access handler, new here; `floor`: a fingerprint's policy wants a challenge; `whole`: which requests are done here.
pub unsafe fn begin(r: *mut ngx_http_request_t, vars: &flow::Vars, floor: bool, whole: Whole) -> Option<ngx_int_t> {
    // SAFETY: as above
    unsafe {
        let (known, runs, at) = match catch_unwind(AssertUnwindSafe(|| facts(r, floor, whole))) {
            Ok(Ok(k)) => k,
            Ok(Err(why)) => {
                flow::left(why);
                return None;
            }
            // (nothing was decided: `cfm.lua` has it, as where the front fails)
            Err(_) => {
                failed(r);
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
        ptr::write(
            s,
            State {
                ev: core::mem::zeroed(),
                r,
                vars: *vars,
                known,
                whole,
                at,
                runs,
                reading: Reading::No,
                seen: false,
                id: 0,
                waits: false,
                hit: None,
                copied: None,
                found: Vec::new(),
                token: String::new(),
                said: Word::default(),
                kept: false,
                inline: false,
                held: false,
                held_scan: false,
                held_told: None,
                slept: false,
                stale: false,
                floor,
            },
        );
        (*s).ev.data = s.cast();
        (*s).ev.handler = Some(answered);
        (*s).ev.log = (*(*r).connection).log;
        (*c).handler = Some(over);
        Some(guarded(r, || on(s)))
    }
}

/// # Safety
/// `r` is live.
unsafe fn failed(r: *mut ngx_http_request_t) {
    flow::front_failed();
    // SAFETY: as above
    let log = unsafe { (*(*r).connection).log };
    ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: cfm_flow failed on a request, which goes to cfm.lua");
}

/// `cfm.lua` has it from here. Its body may have been read, which that finds.
///
/// # Safety
/// As [`on`]'s.
unsafe fn leave(s: *mut State, why: Option<Left>) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        match why {
            Some(why) => flow::left(why),
            None => failed((*s).r),
        }
        (*s).at = At::Over;
        (*s).let_go();
        crate::middle::begin((*s).r, (*s).known.floor);
        Status::NGX_DECLINED.into()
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
                if !s.is_null() {
                    (*s).at = At::Over;
                    (*s).let_go();
                }
                if let Some(e) = refused {
                    flow::get(flow::GET_FAILED_REFUSED);
                    ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: a request's way failed, and it is refused, as it was to be");
                    flow::set(r, (*s).vars[flow::UPSTREAM], e.up.as_bytes());
                    flow::set(r, (*s).vars[flow::PASS], b"");
                    return flow::refuse(r, NGX_HTTP_FORBIDDEN, &[("X-CFM-Action", "x-cfm-action", e.action.as_bytes())]);
                }
                ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: a request's way failed, and it passes");
                if s.is_null() || !flow::to_site(r, &(*s).vars) {
                    return Status::NGX_ERROR.into();
                }
                flow::end_phase(r)
            }
        }
    }
}

/// What needs no waiting, and not the body. An error: `cfm.lua` has it from here, untouched.
///
/// # Safety
/// As [`begin`]'s.
unsafe fn facts(r: *mut ngx_http_request_t, floor: bool, whole: Whole) -> Result<(Known, Option<Runs>, At), Left> {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        let method = str_of(&(*r).method_name);
        let read = matches!(method, b"GET" | b"HEAD");
        // what has a body only where this host has it so, its POSTs are kept here, and this worker knows how far the WAF reads one
        let bodies = whole >= Whole::Bodies && var(r, "cfm_post_mode") == b"on";
        if !read || crate::body::has(r) {
            if !bodies {
                return Err(Left::Body);
            }
            let Some(set) = crate::post::settings().filter(|_| crate::verdict::knows_bodies()) else { return Err(Left::WafSettings) };
            // a form must not be lost here that `cfm.lua` would keep
            if set.enabled && crate::post::is_odd(r) {
                return Err(Left::NoPlace);
            }
        }
        // (only a GET comes back for one: what else has such a word in its address is as any other)
        let back = method == b"GET" && !var(r, "arg_cfm_rt").is_empty();
        // (one that `cfm.lua` kept is its own to put back; and once it is a POST again, nobody else can do what follows from a hit on it)
        let knows = || crate::verdict::knows_bodies() && crate::hit::knows_node() && crate::post::settings().is_some_and(|s| s.enabled);
        if back && !(bodies && knows() && crate::post::names_one(str_of(&(*r).args))) {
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
        known.denied = Some(denied(r, known.cleared).ok_or(Left::Deny)?);
        let runs = match crate::verdict::before(r)? {
            Before::Off => {
                known.waf = Some(Waf::Off);
                None
            }
            Before::Excluded => {
                known.waf = Some(Waf::Excluded);
                None
            }
            Before::Runs(runs) => Some(runs),
        };
        // before the WAF looks, which counts logins: a request is not handed over after that
        if !known.may_ask() {
            return Err(Left::Busy);
        }
        Ok((known, runs, if back { At::Back } else { At::Body }))
    }
}

/// Has an armed deny this client, as of now? None, of one that is cleared: the daemon knows, or decides (`EDGE_CLIENT_DENY = log`); of any other it is asked anyway.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn denied(r: *mut ngx_http_request_t, cleared: bool) -> Option<bool> {
    // SAFETY: as above
    let said = unsafe {
        let ours = var(r, "cfm_geo_native") == b"on";
        let cc = if ours { <[u8; 2]>::try_from(var(r, "cfm_geo_cc")).ok().filter(|c| c.iter().all(u8::is_ascii_alphabetic)) } else { None };
        let asn = if ours { crate::geo::asn_of(r).flatten().map(|(n, _)| n) } else { None };
        address(str_of(&(*(*r).connection).addr_text)).zip(crate::tables::tables()).map(|(ip, t)| t.denied(ip, cc, asn, ngx_time() as i64))
    };
    match said {
        Some(Answer::Yes { mode: Mode::Enforce, .. }) => Some(true),
        Some(Answer::No) => Some(false),
        _ => (!cleared).then_some(false),
    }
}

trait MayAsk {
    fn sure_to_pass(&self) -> bool;
    fn may_ask(&self) -> bool;
}

impl MayAsk for Known {
    /// The daemon is not asked about it.
    fn sure_to_pass(&self) -> bool {
        self.cleared || self.forced || self.denied == Some(true)
    }

    /// Is there a connection for the question about it, if there will be one?
    fn may_ask(&self) -> bool {
        self.sure_to_pass() || crate::ask::room()
    }
}

/// Something went wrong that nobody else makes up for: counted, and said once a minute.
///
/// # Safety
/// `r` is live.
unsafe fn wrong(r: *mut ngx_http_request_t, what: usize, text: &str) {
    flow::body(what);
    if flow::first_in(&format!("wrong|{what}"), ngx_time() as u64, 60) {
        // SAFETY: as above
        let log = unsafe { (*(*r).connection).log };
        ngx_log_error!(NGX_LOG_WARN, log, "[cfm] {} (said once a minute)", text);
    }
}

/// # Safety
/// As [`wrong`]'s.
unsafe fn lost(r: *mut ngx_http_request_t) {
    // SAFETY: as above
    unsafe { wrong(r, flow::BODY_LOST, "a form met a challenge and could not be kept: its visitor has to fill it in again") }
}

/// A POST that came back is not read whole by the WAF.
///
/// # Safety
/// As [`wrong`]'s.
unsafe fn unread(r: *mut ngx_http_request_t) {
    // SAFETY: as above
    unsafe { wrong(r, flow::BACK_UNREAD, "a form that came back from its challenge passes without all that the WAF has to say of it") }
}

/// The body is there.
unsafe extern "C" fn has_read(r: *mut ngx_http_request_t) {
    // SAFETY: nginx calls it with the live request that [`read`] asked for
    unsafe {
        let s = state(r);
        if !s.is_null() && core::mem::replace(&mut (*s).reading, Reading::No) == Reading::Waits {
            (*r).write_event_handler = Some(ngx_http_core_run_phases);
            ngx_http_core_run_phases(r);
        }
    }
}

/// The whole body is read, if it was not. Some: the handler returns this, and comes by again when it is there, or never. After None there may be none all the same:
/// nginx gives none of a request whose body it has thrown away (an `error_page` that leads here).
///
/// # Safety
/// As [`on`]'s.
unsafe fn read(s: *mut State) -> Option<ngx_int_t> {
    // SAFETY: as above
    unsafe {
        if !(*(*s).r).request_body.is_null() {
            return None;
        }
        if (*s).at != At::Back {
            flow::body(flow::BODY_READ);
        }
        (*s).reading = Reading::Asked;
        match crate::body::read((*s).r, has_read) {
            crate::body::Reading::Done => (*s).reading = Reading::No,
            crate::body::Reading::Ends(rc) => {
                ((*s).reading, (*s).at) = (Reading::No, At::Over);
                return Some(rc);
            }
            crate::body::Reading::Waits => {
                // (HTTP/2 may have had the last of it meanwhile)
                if (*s).reading == Reading::Asked {
                    (*s).reading = Reading::Waits;
                    return Some(Status::NGX_DONE.into());
                }
            }
        }
        None
    }
}

/// The WAF's verdict. An error: `cfm.lua` is to ask.
///
/// # Safety
/// As [`on`]'s.
unsafe fn look(s: *mut State) -> Result<(), Left> {
    // SAFETY: as above
    unsafe {
        let (r, known) = ((*s).r, &mut (*s).known);
        let Some(runs) = (*s).runs.as_ref() else { return Ok(()) };
        // (a body may have taken its time.) From here on it has its places: what follows cannot be done twice. One that came back has them since before it was a POST.
        if !(*s).hold((*s).inline && !known.back) && !known.back {
            return Err(Left::Busy);
        }
        #[cfg(feature = "faults")]
        if known.back && var(r, "arg_cfm_fault") == b"back" {
            panic!("a fault that was asked for");
        }
        if !known.back && !known.cleared && crate::post::would_lose(r) {
            return Err(Left::NoPlace);
        }
        let read = (*s).seen || known.back;
        let first = if read { crate::body::first(r) } else { Default::default() };
        let (hits, facts);
        let body = if known.back {
            // it did not come through nginx's body filter
            (hits, facts) = crate::body::memory(r).and_then(|all| crate::waf_body::put_back(r, &all)).unwrap_or_default();
            Body { first: &first, read, hits: hits.as_deref(), facts: facts.as_deref() }
        } else {
            crate::body::told(r, &first, read)
        };
        // the rules on a body are there, and say nothing of this one: `cfm.lua` counts that
        if !known.back && !first.is_empty() && body.hits.is_none() && str_of(&(*r).method_name) == b"POST" && crate::waf::cfm_waf_loaded_v1(ptr::null(), 0, 416) != 0 {
            return Err(Left::Verdict);
        }
        if known.back && body.hits.is_none() && crate::waf::cfm_waf_loaded_v1(ptr::null(), 0, 416) != 0 {
            unread(r);
        }
        let mut out = Decision::empty();
        #[cfg(feature = "faults")]
        let none = known.back && var(r, "arg_cfm_fault") == b"none";
        #[cfg(not(feature = "faults"))]
        let none = false;
        known.waf = Some(match if none { Said::None } else { verdict(r, runs, &body, &mut out)? } {
            Said::Clean => {
                flow::seen(var(r, "host"));
                Waf::Clean
            }
            Said::Hit => {
                let h = if (*s).whole >= Whole::Hits { Doing::of(r, known.cleared, known.back, false) } else { None };
                // (of a POST again what is known counts: there is something else that only the Lua would say)
                let h = h.or_else(|| {
                    known.back.then(|| unread(r))?;
                    Doing::of(r, known.cleared, true, true)
                });
                // (its visitor may wait for ClamAV before the daemon is told)
                (*s).held_told = h.as_ref().map(Doing::tells).filter(|&(mark, more)| crate::ask::hold_told(mark, more));
                match h {
                    Some(h) if known.back || (*s).held_told.is_some() => {
                        // A form that is challenged is kept first: where that fails, nothing was done yet, and `cfm.lua` has the same verdict.
                        if !known.back && matches!(h.waf(), Waf::Hit(h) if h.act == WafAct::Challenge) {
                            let keep = crate::post::may_keep(r) && crate::body::memory(r).is_some();
                            if keep {
                                (*s).token = crate::post::kept(r).ok_or(Left::NoPlace)?;
                            }
                            known.kept = Some(keep);
                        }
                        flow::seen(var(r, "host"));
                        let waf = h.waf();
                        (*s).hit = Some(Box::new(h));
                        waf
                    }
                    Some(_) => return Err(Left::Busy),
                    // (one that is a POST again is nobody else's: what is known of it counts)
                    None if known.back => Waf::Unread,
                    None => return Err(Left::Hit),
                }
            }
            Said::None if known.back => {
                unread(r);
                Waf::Unread
            }
            Said::None => return Err(Left::Verdict),
        });
        Ok(())
    }
}

/// Its upload goes to ClamAV, if it has one. Its body was read, if it is to be. Some: the handler returns this, and comes by again.
///
/// # Safety
/// As [`on`]'s.
unsafe fn scan(s: *mut State) -> Option<ngx_int_t> {
    // SAFETY: as above
    unsafe {
        let r = (*s).r;
        if (*s).id != 0 {
            let id = core::mem::take(&mut (*s).id);
            let found = match crate::ask::scanned(id) {
                Scanned::Answer(a) => cfm_flow::body::infected(&a),
                no => {
                    // no answer: it passes
                    flow::body(flow::SCAN_NONE);
                    ngx_log_error!(NGX_LOG_WARN, (*(*r).connection).log, "[cfm_clamav] inline: no verdict, and the upload passes");
                    if let (Scanned::NotAsked, Some(path)) = (no, (*s).copied.take()) {
                        let _ = std::fs::remove_file(path);
                    }
                    None
                }
            };
            (*s).known.infected = Some(found.is_some());
            if let Some(what) = found {
                flow::body(flow::SCAN_FOUND);
                (*s).found = what;
            }
            return None;
        }
        (*s).let_go_scan();
        let due = match (*s).known.waf {
            None | Some(Waf::Off | Waf::Excluded | Waf::Headers) => false,
            Some(Waf::Hit(h)) => h.act != WafAct::Block && !(h.act == WafAct::Challenge && (*s).known.back),
            _ => true,
        };
        let mut waits = None;
        if due && matches!(str_of(&(*r).method_name), b"POST" | b"PUT") {
            let ip = str_of(&(*(*r).connection).addr_text);
            let partial = (*s).runs.as_ref().is_some_and(Runs::partial);
            let clean = || if (*s).known.waf == Some(Waf::Unread) { Seen { waf: b"off".to_vec(), ..Seen::clean(ip, false) } } else { Seen::clean(ip, partial) };
            let seen = (*s).hit.as_ref().and_then(|h| h.seen(ip)).unwrap_or_else(clean);
            if crate::uploads::hand(r, &seen) == crate::uploads::INLINE {
                waits = crate::uploads::wait().and_then(|ms| Some((crate::uploads::question(r, &seen)?, ms)));
            }
        }
        (*s).known.infected = Some(false);
        if let Some(h) = &(*s).hit {
            h.begin(r);
        }
        let Some((q, ms)) = waits else { return None };
        (*s).known.infected = None;
        (*s).copied = q.copied;
        flow::body(flow::SCAN_ASKED);
        match crate::ask::scan(r, &raw mut (*s).ev, q.text, ms) {
            Some((id, over)) => {
                (*s).id = id;
                if over { scan(s) } else { Some(wait_for(s, id, ms as ngx_msec_t + 1_000)) }
            }
            None => {
                // (as where the daemon is not there)
                flow::body(flow::SCAN_NONE);
                if let Some(path) = (*s).copied.take() {
                    let _ = std::fs::remove_file(path);
                }
                (*s).known.infected = Some(false);
                None
            }
        }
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
    unsafe { wait_for(s, id, crate::ask::patience()) }
}

/// # Safety
/// As [`on`]'s.
unsafe fn wait_for(s: *mut State, id: u64, most: ngx_msec_t) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        let r = (*s).r;
        ((*s).id, (*s).waits, (*s).slept) = (id, true, true);
        // its own time too: it keeps a worker that is to end until it is through, and none waits for good
        ngx_add_timer(&raw mut (*s).ev, most);
        // A client that goes away meanwhile is noticed, but for what it sent: an order is delivered, as by the Lua, though nobody waits for the answer. (It waits no longer
        // than its own timer, above.)
        let sent = !(*r).request_body.is_null() || !matches!(str_of(&(*r).method_name), b"GET" | b"HEAD");
        (*r).read_event_handler = Some(if sent { ngx_http_block_reading } else { ngx_http_test_reading });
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
        if (*s).at == At::Back {
            // (it has none, and nginx says so at once)
            if let Some(rc) = read(s) {
                return rc;
            }
            // Who it is and what it may is asked as of now, as `cfm.lua` does, which reads the GET to its end first: its clearance may be over or taken back meanwhile.
            if core::mem::take(&mut (*s).stale) {
                match catch_unwind(AssertUnwindSafe(|| facts(r, (*s).floor, (*s).whole))) {
                    Ok(Ok((known, runs, _))) => ((*s).known, (*s).runs) = (known, runs),
                    Ok(Err(why)) => return leave(s, Some(why)),
                    Err(_) => return leave(s, None),
                }
            }
            // Its places first, while it is the GET that it came as: that may have taken its time to end, and others the connections that were free. Without them it is
            // `cfm.lua`'s, and what it came for still kept. As the POST it is nobody else's, and must not pass because of us.
            if !(*s).hold(crate::uploads::here(r) == Some(true)) {
                return leave(s, Some(Left::Busy));
            }
            if crate::post::is_back(r) {
                (*s).known.back = true;
                flow::body(flow::BODY_BACK);
                let (addr, host, uri) = (str_of(&(*(*r).connection).addr_text), var(r, "host"), str_of(&(*r).unparsed_uri));
                let plain = crate::hit::plain;
                ngx_log_error!(NGX_LOG_INFO, (*(*r).connection).log, "[cfm] post_resume_applied ip={} host={} uri={} by=cfm-edge", plain(addr), plain(host), plain(uri));
            }
            (*s).at = At::Body;
        }
        if (*s).at == At::Body {
            if (*s).runs.is_some() {
                let (wanted, due) = (!(*s).known.back && crate::body::wanted(r), crate::uploads::due(r));
                // An upload that is to be scanned is read here too, though the WAF gets none of it: nothing that takes time comes between its verdict, which counts
                // logins, and the end. `cfm.lua` reads it after the verdict.
                if wanted || due.is_some() {
                    if let Some(rc) = read(s) {
                        return rc;
                    }
                }
                ((*s).seen, (*s).inline) = (wanted, due == Some(true));
            }
            (*s).at = At::Waf;
        }
        if (*s).at == At::Waf {
            match catch_unwind(AssertUnwindSafe(|| look(s))) {
                Ok(Ok(())) => (),
                Ok(Err(why)) if !(*s).known.back => return leave(s, Some(why)),
                // (nothing was decided: `cfm.lua` has it, as where the front fails)
                Err(_) if !(*s).known.back => return leave(s, None),
                // a POST again, which is nobody else's: it passes unread, as where the engine has no verdict
                _ => {
                    (*s).known.waf = Some(Waf::Unread);
                    unread(r);
                }
            }
            (*s).at = At::Scan;
        }
        #[cfg(feature = "faults")]
        if var(r, "arg_cfm_fault") == b"1" {
            panic!("a fault that was asked for");
        }
        if (*s).at == At::Scan {
            if let Some(rc) = scan(s) {
                return rc;
            }
            if (*s).known.infected == Some(true) && !(&(*s).token).is_empty() {
                crate::post::forget(r, &core::mem::take(&mut (*s).token));
            }
            if let (true, Some(Waf::Hit(h)), Some(d)) = ((*s).known.back, (*s).known.waf, (*s).hit.as_mut()) {
                if h.converted && h.burst {
                    let yes = spared(r);
                    (*s).known.spared = Some(yes);
                    if yes {
                        d.spare();
                    }
                }
            }
            (*s).at = if (*s).known.infected == Some(true) { At::End } else { At::Hit };
        }
        // first what follows from a hit, whatever the end is
        if (*s).at == At::Hit {
            (*s).let_go_told();
            if let Some(h) = (*s).hit.as_mut() {
                // (it waited for the daemon to have the mark)
                if (*s).id != 0 && !crate::ask::heard((*s).id) {
                    flow::hit(flow::HIT_UNTOLD);
                }
                if let Some(id) = h.go(r, &raw mut (*s).ev) {
                    return waits(s, id);
                }
                (*s).id = 0;
            }
            (*s).at = At::End;
        }
        // It is kept for its whole time from now on, however long its visitor waited, and whoever took its room meanwhile.
        if core::mem::take(&mut (*s).slept) && !(&(*s).token).is_empty() {
            (*s).token = crate::post::kept_anew(r, &(*s).token).unwrap_or_default();
            if (&(*s).token).is_empty() {
                (*s).known.kept = Some(false);
                lost(r);
            }
        }
        // (`cfm.lua` looks at the denies here: after the body, the WAF and the scan)
        if core::mem::take(&mut (*s).stale) && (*s).id == 0 {
            (*s).known.denied = denied(r, (*s).known.cleared);
        }
        loop {
            let ask = match next(&(*s).known) {
                Next::End(e) => {
                    (*s).at = At::Over;
                    (*s).let_go();
                    return end(s, &e, &core::mem::take(&mut (*s).said), (*s).kept);
                }
                Next::Ask(a) => a,
            };
            match ask {
                // (the deny: of one that is cleared, where the daemon has to say it)
                Ask::Decision | Ask::Denied => {
                    if (*s).id == 0 {
                        let sure = (*s).held;
                        (*s).let_go_ask();
                        #[cfg(feature = "faults")]
                        let fault = var(r, "arg_cfm_fault") == b"unasked";
                        #[cfg(not(feature = "faults"))]
                        let fault = false;
                        // (a kept answer may be from before the deny)
                        match if fault { None } else { crate::ask::ask(r, &raw mut (*s).ev, sure, ask == Ask::Denied) } {
                            Some((id, true)) => (*s).id = id,
                            Some((id, false)) => return waits(s, id),
                            // (no memory)
                            None => (),
                        }
                    }
                    // no answer: it passes, as `cfm.lua` has it (cfm_ask counts and says so)
                    match if (*s).id == 0 { Got::NotAsked } else { crate::ask::answer(core::mem::take(&mut (*s).id)) } {
                        Got::Answer(body, from) => {
                            (*s).kept = from;
                            (*s).said = answer::read(&body, var(r, "host"), from).unwrap_or_default();
                        }
                        Got::None => (),
                        // It had a place, and nginx has no connection or no memory: rare. It is not left to `cfm.lua` any more, which would count its login, have its
                        // upload scanned and tell the daemon once more.
                        Got::NotAsked => wrong(r, flow::UNASKED, "a request passed without the daemon's word, which could not be asked"),
                    }
                    let d = (*s).said.decision;
                    if ask == Ask::Denied {
                        (*s).known.denied = Some(d.ip == cfm_flow::middle::Act::Block && d.policy);
                    } else {
                        (*s).known.decision = Some(d);
                    }
                }
                Ask::Wait => (*s).known.wait = Some((&(*s).said).throttle.as_ref().map_or(0, |t| wait(r, t))),
                Ask::Keep => {
                    if crate::post::may_keep(r) {
                        if let Some(rc) = read(s) {
                            return rc;
                        }
                        // (the WAF is off here: nobody looked at whether it fits, and nothing was done that `cfm.lua` would do again)
                        if (*s).runs.is_none() && !(*s).known.back && crate::post::would_lose(r) {
                            return leave(s, Some(Left::NoPlace));
                        }
                        (*s).token = crate::post::kept(r).unwrap_or_default();
                        if (&(*s).token).is_empty() && crate::body::memory(r).is_some() {
                            lost(r);
                        }
                    }
                    (*s).known.kept = Some(!(&(*s).token).is_empty());
                }
                // (all of these are known by now)
                Ask::Waf | Ask::Spared | Ask::Scan => panic!("{ask:?}"),
            }
        }
    }
}

/// Is this login, which came back from its challenge, the one of its client that passes? Without a count none is.
///
/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn spared(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        let addr = str_of(&(*(*r).connection).addr_text);
        let client = address(addr).and_then(|ip| cfm_tables::client(ip, crate::tables::tables()));
        let who = client.as_deref().map_or(addr, str::as_bytes);
        crate::waf_rate::cfm_waf_spare_v1(who.as_ptr(), who.len(), crate::waf_judge::logins_secs()) == 1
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
unsafe fn end(s: *mut State, e: &End, said: &Word, kept: bool) -> ngx_int_t {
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
                // (as `cfm.lua`, which leaves the two as they were for an infected upload, and says nothing of a POST that is challenged once more)
                if e.action == "clam_block" {
                    ngx_log_error!(NGX_LOG_WARN, log, "[cfm] clam_block {} sig={}", who(), safe(&(*s).found));
                    return flow::refuse(r, code.into(), &[action]);
                }
                flow::set(r, vars[flow::UPSTREAM], e.up.as_bytes());
                flow::set(r, vars[flow::PASS], b"");
                if by_waf || e.action == "block_replayed" {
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
            Where::Kept => {
                flow::body(flow::BODY_KEPT);
                flow::header(r, action.0, action.2, action.1);
                (*r).headers_out.cache_control = flow::header(r, "Cache-Control", b"no-store", "cache-control");
                // (as above)
                if flow::header(r, "Location", &cfm_flow::body::challenge(str_of(&(*r).unparsed_uri), &(*s).token), "location").is_null() {
                    return Status::NGX_ERROR.into();
                }
                flow::set(r, vars[flow::UPSTREAM], e.up.as_bytes());
                flow::set(r, vars[flow::PASS], b"");
                NGX_HTTP_SEE_OTHER as ngx_int_t
            }
        }
    }
}
