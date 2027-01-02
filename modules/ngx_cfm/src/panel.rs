//! `cfm_flow panel <port> $mode;`: cPanel's ports (NATIVE-PANEL.md, P2). The order and the ends are `cfm_flow::panel`'s; here is what it asks for, and the doing.
//! `$mode`, from a `map` by the listener's port:
//!
//! - `compare`: CFM's `cfm_panel.lua` decides. What needs no waiting is looked at before it runs, and it is given the same verdict of the WAF, for that counts logins. What it
//!   asks the daemon it tells us, and the log phase holds the two ends side by side ([`phase`]).
//! - `on`: no Lua runs. A request waits for the daemon with its body unread, which nginx sends on afterwards as it comes.
//! - anything else: nothing is done here.
//!
//! **Whatever fails or is missing lets the request through to cPanel**, whose own login answers then: a list, a rule or a switch that is not there leaves its step out, and a
//! panic leaves out all of them. cPanel's address is the configuration's (`proxy_pass`), never a variable's that somebody has to set first.
//!
//! One thing is not for a visitor to bring about: a worker without a connection left for its question does not count as a daemon that is away. Else who takes them all
//! would open the front door without the challenge.
//!
//! What `cfm_panel.lua` tells, in the request's own worker:
//!
//! ```c
//! void cfm_panel_said_v1(void *r, int what, int ip, int vhost, int rule, int policy);
//! void cfm_panel_away_v1(void *r, int away);
//! void cfm_panel_gone_v1(void);
//! int cfm_panel_solved_v1(void *r);
//! ```
//!
//! `said`: what became of its question: `what` 0, a decision (`ip`, `vhost`, `rule`: 0 none of these, 1 throttle, 2 challenge, 3 block; `policy`: only an armed policy wants the
//! block), 1 an answer that is none, 2 no answer. `away`: whether it takes the daemon for away: 0 no, 1 yes, 2 yes, for its
//! own client leaves it alone, which nobody here knows. `gone`: the challenge's page did not come, for nobody took the connection.
//!
//! `solved` it asks: 1, this browser solved this port's challenge within [`SOLVED_SECS`], and is to go to cPanel's login. It has no good cookie (this edge has an old
//! secret, the daemon has none, or the browser kept the page's cookie and not this one), and would meet the challenge for ever. Who solves one is noticed in the log phase of the
//! locations that the cookie comes from (`cfm_flow solved <port>;`), by address, port, host and User-Agent: who has all four in common with them goes in, too. What refuses a request
//! comes before this. A browser that keeps no cookie at all never solves one: the daemon wants the page's own.

use core::ffi::{c_int, c_void};
use core::ptr;
use std::cell::{Cell, OnceCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use cfm_clear::{Bound, Verdict};
use cfm_flow::answer;
use cfm_flow::middle::{Act, Decision as Word};
use cfm_flow::panel::{
    self, Ask, Asks, Clearance, Did, End, HEADER_LINES, Known, Learnt, Mode, Next, Policy, Said, Waf, Where, Why, Words, decision_line, denied_line, differ, end_with, next,
    policy_line, waf_line,
};
use cfm_tables::{address, always_alone, never_alone};
use cfm_waf::sha256::digest;
use ngx::core::Status;
use ngx::ffi::{
    NGX_AGAIN, NGX_HTTP_FORBIDDEN, NGX_HTTP_NOT_FOUND, NGX_HTTP_TEMPORARY_REDIRECT, NGX_LOG_ERR, NGX_LOG_NOTICE, NGX_LOG_WARN, ngx_add_timer, ngx_array_push, ngx_conf_t,
    ngx_del_timer, ngx_event_t, ngx_handle_read_event, ngx_http_block_reading, ngx_http_core_run_phases, ngx_http_finalize_request, ngx_http_handler_pt,
    ngx_http_phases_NGX_HTTP_LOG_PHASE, ngx_http_request_t, ngx_http_run_posted_requests, ngx_http_test_reading, ngx_int_t, ngx_pool_cleanup_add, ngx_time, ngx_uint_t,
};
use ngx::http::{HttpModuleMainConf, NgxHttpCoreModule};
use ngx::ngx_log_error;

use crate::ask::Without;
use crate::clear::Whose;
use crate::flow::{self, Panel, var};
use crate::shared::{safe, str_of};
use crate::verdict;
use crate::waf_judge::{Decide, Decision, held};
use crate::waf_request::In;

/// The configuration being read, or this process', has it.
pub static ANY: AtomicBool = AtomicBool::new(false);
/// And it says where a solved challenge's cookie comes from. Without that nothing is remembered, and a CFM from before it does not ask.
pub static SOLVED: AtomicBool = AtomicBool::new(false);

/// For so long nobody is sent to a challenge whose page did not come.
const GONE_SECS: u64 = 30;
/// For so long it is remembered that a browser solved the challenge: time to log in.
const SOLVED_SECS: u32 = 600;
/// A clearance's life where the daemon does not say it, as `cfm_panel.lua`.
const LIFE: u32 = 2700;
/// For so long nothing is compared after the daemon wrote other settings or another token: the Lua looks at its own copies every 10 s, this module every second.
const SETTLED_SECS: i64 = 15;
/// The client went away before there was an answer: the Lua may not have been through.
const LEFT: u16 = 499;

thread_local! {
    /// `CFM_PANEL_WAF`, `CFM_PANEL_FP_POLICY`, `CFM_PANEL_DECISION`: nginx's environment does not change while it runs
    static ENV: OnceCell<[Option<Vec<u8>>; 3]> = const { OnceCell::new() };
    /// when it was last said that two ends differ
    static TOLD: Cell<i64> = const { Cell::new(0) };
    /// the settings and the token this worker had at the last request that was compared, and when they were others
    static NEW: Cell<Option<((u64, u64), i64)>> = const { Cell::new(None) };
}

/// A request on its way here. In its pool, the data of a clean-up.
struct State {
    /// runs when the daemon has answered
    ev: ngx_event_t,
    r: *mut ngx_http_request_t,
    port: Panel,
    known: Known,
    /// `cfm_panel.lua` decides
    compare: bool,
    /// it is through
    over: bool,
    /// the question's id
    id: u64,
    waits: bool,
    learnt: Learnt,
    /// this worker was not told yet what the node sets for its WAF, and the Lua tells it with this request; or the two may go by other settings just now
    skipped: bool,
    /// was the WAF asked here, and by the Lua?
    waf: (bool, bool),
    /// what of the two questions, or of what is known, is not the same
    names: Vec<&'static str>,
}

/// The request ends, whatever became of it.
unsafe extern "C" fn over(data: *mut c_void) {
    // SAFETY: the pool runs it once, its memory still there
    unsafe {
        let s = data as *mut State;
        if (*s).ev.timer_set() != 0 {
            ngx_del_timer(&raw mut (*s).ev);
        }
        ptr::drop_in_place(s);
    }
}

/// # Safety
/// `r` is live, or over with its pool still there. What it gives is used in this call from nginx alone.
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

/// `$host` as the clearance has it, and with it all of `cfm_panel.lua`: nginx has made it small and taken the port away, which leaves an IPv6 address' brackets.
pub fn host(h: &[u8]) -> &[u8] {
    h.strip_prefix(b"[").and_then(|h| h.strip_suffix(b"]")).unwrap_or(h)
}

/// `$http_user_agent`; None: it sent no such header.
///
/// # Safety
/// `r` is live, in its worker's thread; used only while it lives.
pub unsafe fn agent<'a>(r: *mut ngx_http_request_t) -> Option<&'a [u8]> {
    // SAFETY: as above
    unsafe {
        let v = flow::find(r, "http_user_agent");
        (!v.is_null() && (*v).not_found() == 0).then(|| flow::text(v))
    }
}

/// In this module's access handler, in a location of a panel's listener.
///
/// # Safety
/// `r` is live.
pub unsafe fn way(r: *mut ngx_http_request_t, port: &Panel) -> ngx_int_t {
    let declined: ngx_int_t = Status::NGX_DECLINED.into();
    // SAFETY: as above; the indexes are the configuration's
    unsafe {
        let compare = match flow::indexed(r, port.mode) {
            b"on" => false,
            b"compare" => true,
            was => {
                if !matches!(was, b"" | b"off") && first("mode") {
                    ngx_log_error!(NGX_LOG_WARN, (*(*r).connection).log, "[cfm_panel] $cfm_panel_mode is {:?}, which is none: cfm_panel.lua decides, and nothing is compared; said once a minute", safe(was));
                }
                return declined;
            }
        };
        let s = state(r);
        if !s.is_null() && !(*s).compare && !(*s).over {
            return if (*s).waits { NGX_AGAIN as ngx_int_t } else { guarded(r, port, || on(&mut *s)) };
        }
        if compare {
            if s.is_null() && r == (*r).main {
                beside(r, || {
                    let skipped = !settled();
                    if let Some(s) = new(r, port, true) {
                        s.skipped = skipped;
                        let _ = look(s);
                    }
                });
            }
            return declined;
        }
        guarded(r, port, || match new(r, port, false) {
            Some(s) => on(s),
            None => {
                flow::panel(flow::PANEL_LACKED);
                to_panel(r, port)
            }
        })
    }
}

/// Next to the Lua a fault changes nothing for anybody. It is counted all the same: here the request would have gone to cPanel as it is.
///
/// # Safety
/// As [`way`]'s, or `r` is over with its memory still there.
unsafe fn beside<T: Default>(r: *mut ngx_http_request_t, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        flow::panel(flow::PANEL_FAILED);
        // SAFETY: as above
        unsafe { ngx_log_error!(NGX_LOG_ERR, (*(*r).connection).log, "[cfm_panel] cfm-edge failed on a request that cfm_panel.lua decides"); }
        T::default()
    })
}

/// Does the Lua go by the same settings as this module by now? Noticed at a request, as the Lua does: whose copy is older than 10 s then reads anew.
fn settled() -> bool {
    let (has, now) = ((crate::node::loads(), crate::ask::tokens()), ngx_time() as i64);
    // (a worker's first: both have just read them)
    let (had, mut at) = NEW.get().unwrap_or((has, 0));
    if has != had {
        at = now;
    }
    NEW.set(Some((has, at)));
    now - at >= SETTLED_SECS
}

/// What nginx calls must not unwind into it: a fault here leaves the request to cPanel, whatever was to become of it.
///
/// # Safety
/// As [`way`]'s.
unsafe fn guarded(r: *mut ngx_http_request_t, port: &Panel, f: impl FnOnce() -> ngx_int_t) -> ngx_int_t {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        flow::panel(flow::PANEL_FAILED);
        // SAFETY: as above
        unsafe {
            let s = state(r);
            if !s.is_null() {
                ((*s).over, (*s).waits) = (true, false);
            }
            ngx_log_error!(NGX_LOG_ERR, (*(*r).connection).log, "[cfm_panel] cfm-edge failed on a request, which goes to cPanel as it is");
            to_panel(r, port)
        }
    })
}

/// # Safety
/// As [`way`]'s.
unsafe fn to_panel(r: *mut ngx_http_request_t, port: &Panel) -> ngx_int_t {
    // SAFETY: as above; the text is static
    unsafe {
        flow::set(r, port.up, b"cfm_panel_origin");
        flow::end_phase(r)
    }
}

/// None: no memory.
///
/// # Safety
/// As [`way`]'s.
unsafe fn new<'a>(r: *mut ngx_http_request_t, port: &Panel, compare: bool) -> Option<&'a mut State> {
    // SAFETY: as above; the request's own strings
    unsafe {
        let known = known(r, port, compare);
        let c = ngx_pool_cleanup_add((*r).pool, size_of::<State>());
        if c.is_null() {
            return None;
        }
        let s = (*c).data as *mut State;
        // SAFETY: room for one; an event of zeros is one that waits for nothing
        ptr::write(
            s,
            State {
                ev: core::mem::zeroed(),
                r,
                port: *port,
                known,
                compare,
                over: false,
                id: 0,
                waits: false,
                learnt: Learnt::default(),
                skipped: false,
                waf: (false, false),
                names: Vec::new(),
            },
        );
        (*s).ev.data = s.cast();
        (*s).ev.handler = Some(answered);
        (*s).ev.log = (*(*r).connection).log;
        (*c).handler = Some(over);
        Some(&mut *s)
    }
}

/// What is known without asking.
///
/// # Safety
/// As [`way`]'s.
unsafe fn known(r: *mut ngx_http_request_t, port: &Panel, compare: bool) -> Known {
    // SAFETY: as above
    unsafe {
        let node = crate::node::held();
        let set = node.map_or([None; 3], |n| n.panel());
        let mode = |i: usize| {
            ENV.with(|env| {
                let env = env.get_or_init(|| ["CFM_PANEL_WAF", "CFM_PANEL_FP_POLICY", "CFM_PANEL_DECISION"].map(|n| std::env::var_os(n).map(std::os::unix::ffi::OsStringExt::into_vec)));
                Mode::of(env[i].as_deref(), set[i].map(str::as_bytes))
            })
        };
        let ip = address(str_of(&(*(*r).connection).addr_text));
        let alone = ip.and_then(|ip| if always_alone(ip) { Some(true) } else if never_alone(ip) { Some(false) } else { crate::tables::tables().and_then(|t| t.alone(ip)) });
        // (without it every address is a visitor's, and nobody a policy's or a deny's)
        if !compare && (node.is_none() || ip.is_some() && crate::tables::tables().is_none()) {
            flow::panel(flow::PANEL_LACKED);
        }
        Known {
            // (DirectAdmin's port has no such sessions)
            path: panel::path(str_of(&(*r).uri), str_of(&(*r).unparsed_uri), port.scope != "panel:2222"),
            bad_login: !panel::login_reads(var(r, "http_authorization")),
            browser: panel::browser(var(r, "http_user_agent")),
            waf_mode: mode(0),
            policy_mode: mode(1),
            decision_mode: mode(2),
            no_policies: node.and_then(|n| n.policies()) == Some(false),
            alone,
            test: node.zip(ip).is_some_and(|(n, ip)| n.tests(ip)),
            no_waf: verdict::is_off() == Some(true),
            ..Known::default()
        }
    }
}

/// Who asks for what, for the log.
///
/// # Safety
/// As [`way`]'s; used only while the request lives.
unsafe fn asks<'a>(r: *mut ngx_http_request_t, port: &Panel) -> Asks<'a> {
    // SAFETY: as above
    unsafe {
        Asks {
            scope: port.scope.as_bytes(),
            ip: str_of(&*(&raw const (*(*r).connection).addr_text)),
            host: host(var(r, "host")),
            uri: str_of(&*(&raw const (*r).uri)),
            method: str_of(&*(&raw const (*r).method_name)),
            agent: agent(r),
        }
    }
}

/// A line of CFM's own, byte for byte.
///
/// # Safety
/// As [`way`]'s.
unsafe fn say(r: *mut ngx_http_request_t, level: u32, line: &[u8]) {
    // SAFETY: as above
    unsafe {
        let log = (*(*r).connection).log;
        if level as ngx_uint_t <= (*log).log_level {
            ngx::log::log_error(level as ngx_uint_t, log, 0, line);
        }
    }
}

/// Is this the first time in a minute?
fn first(what: &str) -> bool {
    flow::first_in(&format!("panel|{what}"), ngx_time() as u64, 60)
}

/// What needs no waiting, as it is asked for, to the end or to what does. What comes of it is logged where nobody compares.
///
/// # Safety
/// `s` is a live request's, in this module's access handler.
unsafe fn look(s: &mut State) -> Result<End, Ask> {
    // SAFETY: as above
    unsafe {
        loop {
            let ask = match next(&s.known) {
                Next::End(e) => return Ok(e),
                Next::Ask(a) => a,
            };
            match ask {
                Ask::Waf => s.known.waf = Some(waf(s)),
                Ask::Policy => s.known.policy = Some(policy(s)),
                Ask::Clearance => s.known.clearance = Some(clearance(s)),
                // (in any doubt the daemon says it)
                Ask::Denied => {
                    let yes = crate::get::denied(s.r, false) == Some(true);
                    s.known.denied = Some(yes);
                    if yes && !s.compare {
                        say(s.r, NGX_LOG_WARN, &denied_line(&asks(s.r, &s.port)));
                    }
                }
                Ask::Decision | Ask::PageGone | Ask::LeftAlone | Ask::Solved => return Err(ask),
            }
        }
    }
}

/// # Safety
/// As [`look`]'s.
unsafe fn waf(s: &mut State) -> Waf {
    // SAFETY: as above
    unsafe {
        let (r, mut out) = (s.r, Decision::empty());
        let p = verdict::at_panel(r, s.compare, &mut out);
        // (without the rules there is no verdict for the Lua either, and it is not heard asking)
        s.waf.0 = p.as_ref().is_some_and(|p| p.said.is_some());
        // (the Lua tells it at a worker's first request, and this one is not that)
        let Some(p) = p else {
            s.skipped |= s.compare;
            if !s.compare {
                flow::panel(flow::PANEL_LACKED);
            }
            return Waf::Nothing;
        };
        // (with what could not be said, for it is nobody else's request any more)
        let verdict = if p.said == Some(verdict::Said::Hit) { held(r, true).map(|(v, _)| v) } else { None };
        let head = verdict.as_ref().and_then(|v| v.headline());
        let blocks = head.is_some_and(|h| h.action == cfm_waf::judge::Mode::Block);
        let is = match (head, p.headers) {
            (Some(_), _) if blocks => Waf::Block,
            (_, 2) => Waf::Headers,
            (Some(_), _) => Waf::Hit,
            (None, _) => Waf::Nothing,
        };
        if s.compare {
            return is;
        }
        // (a rule that could not say, or a login that could not be counted: the engine says so in the log)
        if p.said.is_none() || out.lacks() {
            flow::panel(flow::PANEL_LACKED);
        }
        let a = asks(r, &s.port);
        let ip = || String::from_utf8_lossy(a.ip);
        for (id, text) in verdict.iter().flat_map(|v| &v.evidence) {
            crate::hit::evidence(r, *id, text);
        }
        if p.headers == 1 && first(&format!("lines|{}", ip())) {
            let line = [b"[cfm_panel_waf] header_lines=over_max action=logonly ip=", a.ip, b" host=", a.host].concat();
            say(r, NGX_LOG_WARN, &line);
        }
        let line = match (is, head) {
            (Waf::Headers, _) => Some(("block", HEADER_LINES.as_bytes(), None)),
            (_, Some(h)) => Some((h.action.name(), &h.reason[..], Some(h.id))),
            _ => None,
        };
        if let Some((tier, reason, id)) = line.filter(|(.., id)| first(&format!("waf|{}|{id:?}", ip()))) {
            say(r, NGX_LOG_WARN, &waf_line(s.known.waf_mode, tier, reason, id, &a));
        }
        is
    }
}

/// # Safety
/// As [`look`]'s.
unsafe fn policy(s: &State) -> Policy {
    // SAFETY: as above
    unsafe {
        let Some((id, Some(p))) = flow::policy(s.r) else { return Policy::None };
        let (is, does, level) = match p {
            cfm_tables::Policy::Deny => (Policy::Deny, "deny", NGX_LOG_WARN),
            cfm_tables::Policy::Challenge => (Policy::Challenge, "challenge", NGX_LOG_NOTICE),
            cfm_tables::Policy::ChallengeV2 => (Policy::Challenge, "challenge_v2", NGX_LOG_NOTICE),
        };
        if !s.compare {
            say(s.r, level, &policy_line(s.known.policy_mode, does, format!("{id:08x}").as_bytes(), &asks(s.r, &s.port)));
        }
        is
    }
}

/// The client's clearance for this port; empty: none that could be one.
///
/// # Safety
/// As [`look`]'s.
unsafe fn token<'a>(r: *mut ngx_http_request_t, port: &Panel) -> &'a [u8] {
    // SAFETY: as above
    let t = unsafe { var(r, port.cookie) };
    if t.iter().any(|c| c.is_ascii_control() || *c == b';') { b"" } else { t }
}

/// # Safety
/// As [`look`]'s.
unsafe fn clearance(s: &State) -> Clearance {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        let (r, token) = (s.r, token(s.r, &s.port));
        let (ip, mut is) = (str_of(&(*(*r).connection).addr_text), Clearance::Cannot("missing_clearance_secret"));
        crate::ask::with_token(|secret| {
            let b = Bound { ip, host: var(r, "host"), scope: s.port.scope.as_bytes(), secret };
            is = match cfm_clear::check(token, &b, ngx_time() as i64, &digest) {
                Verdict::Ok => Clearance::Good,
                Verdict::Missing => Clearance::None("missing"),
                Verdict::MissingSecret => Clearance::Cannot("missing_clearance_secret"),
                Verdict::BadSig => Clearance::None("bad_sig"),
                Verdict::Expired => Clearance::None("expired"),
                Verdict::IpMismatch => Clearance::None("ip_mismatch"),
                Verdict::HostMismatch => Clearance::None("host_mismatch"),
                Verdict::ScopeMismatch => Clearance::None("scope_mismatch"),
            };
        });
        if !s.compare {
            let log = (*(*r).connection).log;
            match is {
                Clearance::None(why) if !token.is_empty() && first(&format!("trace|{}", String::from_utf8_lossy(ip))) => {
                    ngx_log_error!(NGX_LOG_WARN, log, "[cfm_panel_trace] scope={} ip={} host={} cookie_present=1 validator_reason={}", s.port.scope, safe(ip), safe(var(r, "host")), why);
                }
                Clearance::Cannot(why) if first("secret") => {
                    ngx_log_error!(NGX_LOG_ERR, log, "[cfm_panel] no clearance can be checked ({}): browsers reach the panel's login without the challenge; said once a minute", why);
                }
                _ => (),
            }
        }
        is
    }
}

/// As far as it goes: to its end, or until it has to wait.
///
/// # Safety
/// As [`look`]'s, and nobody compares.
unsafe fn on(s: &mut State) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        let r = s.r;
        #[cfg(feature = "faults")]
        if var(r, "arg_cfm_fault") == b"1" {
            panic!("a fault that was asked for");
        }
        loop {
            match look(s) {
                Ok(e) => {
                    s.over = true;
                    return end(s, &e);
                }
                Err(Ask::Decision) => {
                    if s.id == 0 {
                        match crate::ask::ask(r, &raw mut s.ev, false, false) {
                            Some((id, true)) => s.id = id,
                            Some((id, false)) => return wait(s, id),
                            None => (),
                        }
                    }
                    s.known.said = Some(said(s));
                }
                Err(Ask::PageGone) => s.known.page_gone = Some(flow::panel_page_is_gone(GONE_SECS)),
                Err(Ask::Solved) => s.known.solved = Some(solved(r, s.port.scope, true)),
                Err(_) => s.known.left_alone = Some(crate::ask::cfm_ask_open_v1() == 1),
            }
        }
    }
}

/// Who it is, for [`solved`].
///
/// # Safety
/// As [`state`]'s.
unsafe fn who(r: *mut ngx_http_request_t, scope: &str) -> String {
    // SAFETY: as above
    unsafe { format!("{scope}|{}|{}|{}", String::from_utf8_lossy(str_of(&(*(*r).connection).addr_text)), host(var(r, "host")).escape_ascii(), var(r, "http_user_agent").escape_ascii()) }
}

/// Did this browser solve this port's challenge a short while ago? Then it is let in, and that is said. `row`: a good cookie would be seen here, too, and it is counted how many come without one.
///
/// # Safety
/// As [`way`]'s.
unsafe fn solved(r: *mut ngx_http_request_t, scope: &str, row: bool) -> bool {
    // SAFETY: as above
    unsafe {
        let who = who(r, scope);
        if !flow::panel_has_solved(&who, SOLVED_SECS) {
            return false;
        }
        flow::panel(flow::PANEL_LET_IN);
        if row {
            flow::panel_row(&who);
        }
        if first(&format!("solved|{who}")) {
            let ip = str_of(&(*(*r).connection).addr_text);
            ngx_log_error!(
                NGX_LOG_WARN, (*(*r).connection).log,
                "[cfm_panel] scope={} ip={} solved the challenge and came back without a good cookie: it reaches the panel's login; said once a minute of it", scope, safe(ip)
            );
        }
        true
    }
}

/// What became of the question.
///
/// # Safety
/// As [`on`]'s.
unsafe fn said(s: &mut State) -> Said {
    // SAFETY: as above
    unsafe {
        let got = if s.id == 0 { Err(Without::Full) } else { crate::ask::outcome(core::mem::take(&mut s.id)) };
        match got {
            Ok((body, kept)) => {
                let (Some(d), Some((ip, vhost, rule))) = (answer::read(&body, b"", kept), answer::words(&body)) else { return Said::Nonsense };
                let words = Words { ip: &ip, vhost: &vhost, rule: rule.as_deref(), kept };
                if let Some(line) = decision_line(s.known.decision_mode, &words, &asks(s.r, &s.port)) {
                    say(s.r, NGX_LOG_WARN, &line);
                }
                Said::Decision(d.decision)
            }
            Err(Without::Error) => Said::Nonsense,
            // (see the module's text)
            Err(Without::Full) => {
                flow::panel(flow::PANEL_UNASKED);
                if first("full") {
                    ngx_log_error!(NGX_LOG_WARN, (*(*s.r).connection).log, "[cfm_panel] the daemon could not be asked, for no connection is left: its word is missing, and a browser meets the challenge all the same; said once a minute");
                }
                Said::Nonsense
            }
            Err(Without::Token | Without::Silence) => Said::Away,
        }
    }
}

/// The request waits for this question, its body where it is.
///
/// # Safety
/// As [`on`]'s.
unsafe fn wait(s: &mut State, id: u64) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        let r = s.r;
        (s.id, s.waits) = (id, true);
        // its own time too: it keeps a worker that is to end until it is through, and none waits for good
        ngx_add_timer(&raw mut s.ev, crate::ask::patience());
        // (a client that goes away meanwhile is noticed, but for one with a body: what is in the socket then is not ours to read)
        (*r).read_event_handler = Some(if crate::body::has(r) { ngx_http_block_reading } else { ngx_http_test_reading });
        (*r).write_event_handler = Some(ngx_http_core_run_phases);
        if ngx_handle_read_event((*(*r).connection).read, 0) != Status::NGX_OK.into() {
            return Status::NGX_ERROR.into();
        }
        NGX_AGAIN as ngx_int_t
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

/// # Safety
/// As [`on`]'s.
unsafe fn end(s: &mut State, e: &End) -> ngx_int_t {
    // SAFETY: as above; what is set is static, or in the request's pool
    unsafe {
        let (r, port) = (s.r, s.port);
        flow::panel_end(e.why, false, false);
        if e.door {
            flow::header(r, "X-CFM-Panel-Scope", port.scope.as_bytes(), "x-cfm-panel-scope");
            flow::header(r, "X-CFM-Panel-Clearance", s.known.clearance.map_or("", Clearance::word).as_bytes(), "x-cfm-panel-clearance");
        }
        if !e.action.is_empty() {
            flow::header(r, "X-CFM-Action", e.action.as_bytes(), "x-cfm-action");
        }
        if !e.up.is_empty() {
            flow::set(r, port.up, e.up.as_bytes());
        }
        if e.why == Why::DaemonAway && first("away") {
            ngx_log_error!(
                NGX_LOG_ERR, (*(*r).connection).log,
                "[cfm_panel] the daemon does not answer: browsers reach the panel's login without the challenge; said once a minute"
            );
        }
        match e.to {
            Where::Panel => {
                if e.refresh {
                    let life = crate::node::held().and_then(|n| n.clearance()).unwrap_or((LIFE, true));
                    let whose = Whose { host: var(r, "host"), scope: port.scope, cookie: &port.cookie["cookie_".len()..] };
                    crate::clear::renew(r, &whose, token(r, &port), life, e.touch);
                }
                flow::end_phase(r)
            }
            Where::Challenge => {
                let to = panel::challenge(str_of(&(*r).unparsed_uri), str_of(&(*r).args));
                (*r).headers_out.cache_control = flow::header(r, "Cache-Control", b"no-store", "cache-control");
                // (not as nginx's own `headers_out.location`, which it would make a whole URL of, without the port)
                if flow::header(r, "Location", &to, "location").is_null() {
                    return Status::NGX_ERROR.into();
                }
                NGX_HTTP_TEMPORARY_REDIRECT as ngx_int_t
            }
            Where::Refused => flow::refuse(r, NGX_HTTP_FORBIDDEN, &[]),
            Where::Nowhere => NGX_HTTP_NOT_FOUND as ngx_int_t,
        }
    }
}

// ── next to `cfm_panel.lua` ──

/// The handler of the log phase, where the configuration has the directive. False: no memory.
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

/// The request that is compared, if it is one.
///
/// # Safety
/// As [`state`]'s.
unsafe fn compared<'a>(r: *mut ngx_http_request_t) -> Option<&'a mut State> {
    // SAFETY: as above
    unsafe {
        flow::panel_of(r)?;
        state(r).as_mut().filter(|s| s.compare && !s.over)
    }
}

/// The engine is asked about a request: by `cfm_panel.lua`, as we did? `of` says what is not the same of the two questions. False: something is not, and our verdict is
/// not for it. True for everybody else's request.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn asked(r: *mut ngx_http_request_t, of: impl FnOnce(&In, &Decide) -> Vec<&'static str>) -> bool {
    if verdict::asks_itself() {
        return true;
    }
    // SAFETY: as above; a fault is no "same"
    unsafe {
        beside(r, || {
            let Some(s) = compared(r) else { return true };
            if core::mem::replace(&mut s.waf.1, true) || !s.waf.0 {
                return true;
            }
            let names = verdict::panel_question(r, of).unwrap_or_default();
            let same = names.is_empty();
            s.names.extend(names);
            same
        })
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the request the caller runs for. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_panel_said_v1(r: *mut c_void, what: c_int, ip: c_int, vhost: c_int, rule: c_int, policy: c_int) {
    let act = |n: c_int| match n {
        1 => Act::Throttle,
        2 => Act::Challenge,
        3 => Act::Block,
        _ => Act::Allow,
    };
    let said = match what {
        0 => Said::Decision(Word { ip: act(ip), vhost: act(vhost), rule: act(rule), policy: policy != 0, not_revoked: false }),
        1 => Said::Nonsense,
        _ => Said::Away,
    };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as above
        if let Some(s) = unsafe { (r as *mut ngx_http_request_t).as_mut().and_then(|r| compared(r)) } {
            s.learnt.said = Some(said);
        }
    }));
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_panel_said_v1`]'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_panel_away_v1(r: *mut c_void, away: c_int) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as above
        let Some(s) = (unsafe { (r as *mut ngx_http_request_t).as_mut().and_then(|r| compared(r)) }) else { return };
        s.learnt.away = Some(away != 0);
        if away == 2 {
            return;
        }
        // what it would be here, as of now
        let ours = match s.learnt.said {
            Some(Said::Away) => true,
            said => flow::panel_page_is_gone(GONE_SECS) || said != Some(Said::Nonsense) && crate::ask::cfm_ask_open_v1() == 1,
        };
        if ours != (away != 0) {
            s.names.push("away");
        }
    }));
}

/// See the module's text.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_panel_gone_v1() {
    flow::panel_page_gone();
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_panel_said_v1`]'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_panel_solved_v1(r: *mut c_void) -> c_int {
    let r = r as *mut ngx_http_request_t;
    // SAFETY: as above
    unsafe {
        if r.is_null() {
            return 0;
        }
        beside(r, || {
            let s = compared(r);
            let yes = flow::panel_of(r).is_some_and(|p| solved(r, p.scope, s.as_ref().is_some_and(|s| !s.skipped)));
            if let Some(s) = s {
                s.learnt.solved = Some(yes);
            }
            c_int::from(yes)
        })
    }
}

/// The first header of the answer with this name and beginning: what was there before cPanel's own.
///
/// # Safety
/// As [`state`]'s.
unsafe fn sent<'a>(r: *mut ngx_http_request_t, name: &[u8], begins: &[u8]) -> Option<&'a [u8]> {
    // SAFETY: as above
    unsafe { crate::middle::sent_as(r, name, |v| v.starts_with(begins)) }
}

unsafe extern "C" fn phase(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls it with a request that is over, its memory still there
    unsafe {
        beside(r, || {
            if let Some(p) = flow::solved_of(r) {
                // (an empty one is a daemon's that has no secret: solved all the same)
                if sent(r, b"Set-Cookie", &[&p.cookie.as_bytes()["cookie_".len()..], b"="].concat()).is_some() {
                    flow::panel_solved(&who(r, p.scope));
                }
                return;
            }
            let Some(s) = compared(r) else { return };
            let (status, port) = ((*r).headers_out.status as u16, s.port);
            s.over = true;
            if status == LEFT || status == 0 {
                return;
            }
            if s.skipped {
                return flow::panel(flow::PANEL_SKIPPED);
            }
            let of = |name: &[u8]| sent(r, name, b"").unwrap_or_default();
            let did = Did {
                status,
                up: flow::indexed(r, port.up),
                scope: of(b"X-CFM-Panel-Scope"),
                clearance: of(b"X-CFM-Panel-Clearance"),
                action: of(b"X-CFM-Action"),
                cache: of(b"Cache-Control"),
                location: of(b"Location"),
                cookie: sent(r, b"Set-Cookie", &[&port.cookie.as_bytes()["cookie_".len()..], b"="].concat()).is_some(),
            };
            let mut names = core::mem::take(&mut s.names);
            if s.waf.0 != s.waf.1 {
                names.push("waf");
            }
            if !SOLVED.load(Relaxed) {
                s.learnt.solved.get_or_insert(false);
            }
            let end = end_with(&s.known, &s.learnt);
            match &end {
                Ok(e) => names.extend(differ(e, &s.known, &did, port.scope.as_bytes(), &panel::challenge(str_of(&(*r).unparsed_uri), str_of(&(*r).args)))),
                Err(_) => names.push("short"),
            }
            if names.is_empty() {
                if let Ok(e) = &end {
                    flow::panel_end(e.why, true, s.known.alone == Some(true));
                }
                return;
            }
            // the Lua may have been the first to see what the daemon wrote this very second
            crate::node::look_now((*(*r).connection).log);
            crate::ask::look_now((*(*r).connection).log);
            if !settled() {
                return flow::panel(flow::PANEL_SKIPPED);
            }
            flow::panel(if end.is_err() { flow::PANEL_SHORT } else { flow::PANEL_DIFFER });
            let now = ngx_time() as i64;
            if TOLD.replace(now) != now {
                let by = end.map_or_else(|a| format!("{a:?}?"), |e| format!("{:?} {:?}", e.to, e.why));
                ngx_log_error!(
                    NGX_LOG_WARN, (*(*r).connection).log, "[cfm_panel] native_differ in={} scope={} by=[{}] was=[{} {} {}] path={:?}",
                    names.join(","), port.scope, by, status, safe(did.up), safe(did.clearance), s.known.path
                );
            }
        })
    }
    Status::NGX_DECLINED.into()
}
