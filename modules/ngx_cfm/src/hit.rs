//! A hit of the WAF (NATIVE-FLOW.md, steps 5.5 and 5.6): what CFM's `cfm.lua` does with one. The daemon is told of it, the log has its lines, and
//! the request ends as `cfm_flow::middle` says, or goes on. What is told, and how often, is `cfm_waf::told`'s.
//!
//! On a host whose `$mode` of `cfm_middle` is `all`, or `whole` for a request with a body, cfm-edge does it ([`Doing`], from get.rs). Where a hit is `cfm.lua`'s and the mode is another one, or
//! the request was left to it, what `cfm.lua` told and did is held against what this would have:
//!
//! ```c
//! void cfm_hit_told_v1(uint32_t push_secs, int redirect);
//! int cfm_hit_hold_v1(void *r);
//! void cfm_hit_said_v1(void *r, int what, const unsigned char *text, size_t len,
//!                      const unsigned char *key, size_t key_len, uint32_t secs);
//! ```
//!
//! `told`, once in a worker: the node's `push_cooldown_sec`, and whether rule 530's redirect is on. Without it every hit is `cfm.lua`'s. `hold`: right after the verdict,
//! with nothing of another request between; 1, this one is compared, and `said` is to be called with all that follows, in its order. `what`: 1 the daemon was told of the hit (`text`, its JSON;
//! empty: it had heard of this client lately), `key` and `secs` what that goes by; 2 it was told of the refusal (`text`); 3 the crawler was sent there (`text`).
//! The end is the log phase's (middle.rs). The log has the names of what differs, and nothing that a visitor sent.

use core::ffi::{c_int, c_void};
use core::ptr;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use cfm_flow::answer::fields_differ;
use cfm_flow::middle::{self, Held, Waf, WafAct};
use cfm_flow::question::Tls;
use cfm_tables::address;
use cfm_waf::judge::{Cleared, Mode, Verdict, evidence_text};
use cfm_waf::told::{Told, Who, without_cart};
use ngx::ffi::{NGX_LOG_INFO, NGX_LOG_WARN, ngx_event_t, ngx_http_request_t, ngx_pool_cleanup_add, ngx_time};
use ngx::ngx_log_error;

use crate::flow::{self, var};
use crate::shared::str_of;
use crate::uploads::Seen;

const IP: &[u8] = b"/nginx/ip";
const OBSERVE: &[u8] = b"/nginx/observe";
/// Lines of evidence: one of a rule and client in so many seconds, and so many clients are remembered.
const EVIDENCE_EVERY: i64 = 60;
const EVIDENCE_MOST: usize = 1000;
const LINE_MOST: usize = 1024;

#[derive(Clone, Copy)]
struct Node {
    push_secs: u32,
    redirect: bool,
}

thread_local! {
    static NODE: Cell<Option<Node>> = const { Cell::new(None) };
    static EVIDENCE: RefCell<HashMap<(u32, Vec<u8>), i64>> = RefCell::default();
    /// when it was last said that something differs
    static SAID: Cell<i64> = const { Cell::new(0) };
}

/// See the module's text. In a worker's own thread.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_hit_told_v1(push_secs: u32, redirect: c_int) {
    NODE.set((push_secs > 0).then_some(Node { push_secs, redirect: redirect != 0 }));
}

/// By the daemon's file (waf_settings.rs), else as this worker's Lua told it.
fn node() -> Option<Node> {
    match crate::waf_settings::settings() {
        Some(s) => Some(Node { push_secs: s.push_secs, redirect: s.redirect }),
        None => NODE.get(),
    }
}

/// Does this worker know what the node sets, so that a hit can be done here?
pub fn knows_node() -> bool {
    node().is_some()
}

/// For the log, as the Lua's `log_sanitize`: what would end a line, or act on a terminal, as `\xNN`.
pub fn plain(s: &[u8]) -> String {
    let mut o = Vec::with_capacity(s.len());
    for &c in s.iter().take(LINE_MOST) {
        match c {
            0..=31 | 127 => o.extend(format!("\\x{c:02X}").as_bytes()),
            _ => o.push(c),
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// What follows from a hit before the request's own end, in `cfm.lua`'s order.
enum Step<'a> {
    Push(Told<'a>),
    Refused(Told<'a>),
    /// a crawler, to the page without what would fill a cart
    Sent,
    /// a POST that came back from a challenge, and is refused, for it would meet another
    Again(Told<'a>),
}

/// A verdict that is to be acted on.
struct Hit {
    verdict: Verdict,
    after: Option<Cleared>,
    cleared: bool,
    proxied: bool,
    node: Node,
}

impl Hit {
    /// The one that was just made. None: it is none of these, or nobody here knows what the node sets. `any`: see `waf_judge::held`.
    ///
    /// # Safety
    /// `r` is live, in its worker's thread.
    unsafe fn of(r: *mut ngx_http_request_t, cleared: bool, any: bool) -> Option<Hit> {
        // SAFETY: as above
        unsafe {
            let node = node()?;
            let (verdict, after) = crate::waf_judge::held(r, any)?;
            let peer = var(r, "realip_remote_addr");
            let proxied = !peer.is_empty() && peer != str_of(&(*(*r).connection).addr_text);
            Some(Hit { verdict, after, cleared, proxied, node })
        }
    }

    /// None: nothing hit.
    fn seen(&self, ip: &[u8]) -> Option<Seen> {
        let t = self.told()?;
        Some(Seen { ip: ip.to_vec(), waf: t.action.name().as_bytes().to_vec(), rule: t.by.id.to_string().into_bytes(), tag: t.by.reason.clone() })
    }

    fn told(&self) -> Option<Told<'_>> {
        Told::of(&self.verdict, self.after.as_ref(), self.cleared)
    }

    /// What the flow goes by. None: nothing hit, and there is only something to log.
    fn is(&self) -> Option<middle::Hit> {
        let t = self.told()?;
        Some(middle::Hit {
            act: match t.action {
                Mode::Block => WafAct::Block,
                Mode::Logonly | Mode::Disabled => WafAct::Logonly,
                _ => WafAct::Challenge,
            },
            converted: t.from.is_some(),
            identity: t.identity(),
            burst: t.burst().is_some(),
            crawl: self.node.redirect && !self.proxied && t.crawl(),
            own: t.own(),
        })
    }

    /// `back`: the POST came back from a challenge; then, is it the login that passes?
    fn steps(&self, back: Option<bool>) -> Vec<Step<'_>> {
        let (Some(t), Some(h)) = (self.told(), self.is()) else { return Vec::new() };
        match (h.act, t.burst().filter(|_| back != Some(true))) {
            (WafAct::Challenge, _) if back.is_some() => vec![Step::Again(t)],
            (_, Some(b)) => vec![Step::Push(b), Step::Refused(b)],
            (WafAct::Block, _) if h.own => vec![Step::Push(t)],
            (WafAct::Block, _) => vec![Step::Refused(t), Step::Push(t)],
            _ if h.crawl => vec![Step::Push(t), Step::Sent],
            _ => vec![Step::Push(t)],
        }
    }
}

/// # Safety
/// `r` is live; `headers` are its own.
unsafe fn who<'a>(r: *mut ngx_http_request_t, headers: &'a [(&'a [u8], &'a [u8])], fingerprint: &'a [u8]) -> Who<'a> {
    // SAFETY: as above
    unsafe {
        Who {
            ip: str_of(&*(&raw const (*(*r).connection).addr_text)),
            host: var(r, "host"),
            uri: str_of(&*(&raw const (*r).unparsed_uri)),
            method: str_of(&*(&raw const (*r).method_name)),
            headers,
            agent: var(r, "http_user_agent"),
            fingerprint,
        }
    }
}

/// The client's own handshake; through a trusted proxy it is the proxy's, and nobody's.
///
/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn fingerprint(r: *mut ngx_http_request_t, proxied: bool) -> Vec<u8> {
    if proxied {
        return Vec::new();
    }
    // SAFETY: as above
    let t = unsafe { Tls { tuple: var(r, "cfm_tls_tuple"), ja4: var(r, "cfm_ja4"), ja4n: var(r, "cfm_ja4n"), ..Tls::default() } };
    t.fingerprint().unwrap_or_default()
}

/// The hit of a request that cfm-edge does itself, and how far it is.
pub struct Doing {
    hit: Hit,
    at: usize,
    /// the daemon heard of the step that it is at, or will not
    pushed: bool,
    /// as in `Hit::steps`
    back: Option<bool>,
}

impl Doing {
    /// None: it is `cfm.lua`'s.
    ///
    /// # Safety
    /// As [`Hit::of`]'s.
    pub unsafe fn of(r: *mut ngx_http_request_t, cleared: bool, back: bool, any: bool) -> Option<Doing> {
        // SAFETY: as above
        Some(Doing { hit: unsafe { Hit::of(r, cleared, any) }?, at: 0, pushed: false, back: back.then_some(false) })
    }

    /// The login that came back is the one that passes.
    pub fn spare(&mut self) {
        self.back = Some(true);
    }

    /// What goes with an upload, of whom.
    pub fn seen(&self, ip: &[u8]) -> Option<Seen> {
        self.hit.seen(ip)
    }

    pub fn waf(&self) -> Waf {
        self.hit.is().map_or(Waf::Clean, Waf::Hit)
    }

    /// What it has to tell the daemon, for `ask::hold_told`: a mark, and how much. A client without the mark would be let off with less at the challenge.
    pub fn tells(&self) -> (bool, usize) {
        match self.hit.is().map(|h| h.act) {
            None => (false, 0),
            Some(WafAct::Challenge) if self.back.is_none() => (true, 1),
            Some(_) => (false, 2),
        }
    }

    /// Where the crawler goes.
    ///
    /// # Safety
    /// `r` is live.
    pub unsafe fn to(r: *mut ngx_http_request_t) -> Vec<u8> {
        // SAFETY: as above
        without_cart(unsafe { str_of(&(*r).unparsed_uri) })
    }

    /// What the log has of it before anything is done: first, once. After this the request is not `cfm.lua`'s any more.
    ///
    /// # Safety
    /// As [`Hit::of`]'s.
    pub unsafe fn begin(&self, r: *mut ngx_http_request_t) {
        // SAFETY: as above
        unsafe {
            let addr = str_of(&*(&raw const (*(*r).connection).addr_text));
            flow::hit(flow::HIT_DONE);
            for (id, text) in &self.hit.verdict.evidence {
                evidence(r, *id, text);
            }
            if let Some((t, from)) = self.hit.told().and_then(|t| Some((t, t.from?))) {
                ngx_log_error!(
                    NGX_LOG_INFO, (*(*r).connection).log, "[cfm] waf_post_clearance_convert ip={} reason={} from={} to={}",
                    plain(addr), plain(&t.by.reason), from.name(), t.action.name()
                );
            }
        }
    }

    /// Goes on as far as it can, after [`Self::begin`]. Some: the id of what the request waits for (`ask::tell_first`), and then it is called again. That the daemon did not
    /// hear it is the caller's to count.
    ///
    /// # Safety
    /// As [`Hit::of`]'s; `ev` as in `ask::tell_first`.
    pub unsafe fn go(&mut self, r: *mut ngx_http_request_t, ev: *mut ngx_event_t) -> Option<u64> {
        // SAFETY: as above
        unsafe {
            let log = (*(*r).connection).log;
            let (addr, host) = (str_of(&*(&raw const (*(*r).connection).addr_text)), var(r, "host"));
            let steps = self.hit.steps(self.back);
            let sent = self.hit.told().map_or(0, |t| t.by.id);
            while let Some(step) = steps.get(self.at) {
                match step {
                    Step::Push(t) => {
                        if !core::mem::replace(&mut self.pushed, true) {
                            // (no store, no room in it: it is told)
                            if crate::waf_rate::first(&t.key(addr), addr, t.window(self.hit.node.push_secs)) == 0 {
                                flow::hit(flow::HIT_QUIET);
                            } else {
                                flow::hit(flow::HIT_TOLD);
                                let (headers, fp) = (crate::waf::headers(r), fingerprint(r, self.hit.proxied));
                                let body = t.push(&who(r, &headers, &fp));
                                if matches!(t.action, Mode::Logonly | Mode::Block) {
                                    if !crate::ask::tell(IP, &body) {
                                        flow::hit(flow::HIT_UNTOLD);
                                    }
                                } else {
                                    match crate::ask::tell_first(r, ev, IP, body) {
                                        Some((id, false)) => return Some(id),
                                        Some((id, true)) if crate::ask::heard(id) => (),
                                        Some(_) => flow::hit(flow::HIT_UNTOLD),
                                        None => flow::hit(flow::HIT_UNTOLD),
                                    }
                                }
                            }
                        }
                        self.pushed = false;
                        ngx_log_error!(
                            NGX_LOG_INFO, log, "[cfm] waf_{} ip={} host={} reason={} waf_rule_id={}",
                            t.action.name(), plain(addr), plain(host), plain(&t.by.reason), t.by.id
                        );
                    }
                    Step::Refused(t) => {
                        if t.from.is_some() && t.action == Mode::Logonly {
                            ngx_log_error!(
                                NGX_LOG_INFO, log, "[cfm] login_capped_pc ip={} host={} reason={} waf_rule_id={}",
                                plain(addr), plain(host), plain(&t.by.reason), t.by.id
                            );
                        }
                        if !crate::ask::tell(OBSERVE, &t.refused(&who(r, &[], b""), 403)) {
                            flow::hit(flow::HIT_UNTOLD);
                        }
                    }
                    Step::Again(t) => {
                        if !crate::ask::tell(OBSERVE, &t.refused_again(&who(r, &[], b""), 403)) {
                            flow::hit(flow::HIT_UNTOLD);
                        }
                    }
                    Step::Sent => {
                        ngx_log_error!(NGX_LOG_INFO, log, "[cfm] cart_crawl_redirect ip={} host={} waf_rule_id={}", plain(addr), plain(host), sent);
                    }
                }
                self.at += 1;
            }
            self.at = usize::MAX;
            None
        }
    }
}

/// The line of a rule whose record alone cannot tell an attack from a visitor, as `cfm_waf.lua`'s `log_evidence`.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn evidence(r: *mut ngx_http_request_t, rule: u32, text: &[u8]) {
    // SAFETY: as above
    unsafe {
        let addr = str_of(&(*(*r).connection).addr_text);
        let now = ngx_time() as i64;
        let first = EVIDENCE.with_borrow_mut(|all| {
            let who = (rule, addr.to_vec());
            if all.get(&who).is_some_and(|at| now - at < EVIDENCE_EVERY) {
                return false;
            }
            if all.len() >= EVIDENCE_MOST {
                all.clear();
            }
            all.insert(who, now);
            true
        });
        if first {
            ngx_log_error!(
                NGX_LOG_WARN, (*(*r).connection).log, "[cfm_waf] evidence rule={} host=\"{}\" ip={} value=\"{}\"",
                rule, evidence_text(var(r, "host")), evidence_text(addr), evidence_text(text)
            );
        }
    }
}

/// `cfm.lua` hands over an upload, right after the verdict: as it would have been here? (NATIVE-FLOW.md, step 5.6 a)
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn compare_upload(r: *mut ngx_http_request_t, seen: &Seen) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as above
        unsafe {
            let Some(text) = crate::middle::noted(r).filter(|_| crate::uploads::is_form(r)) else { return };
            let Some(l) = middle::learnt(text).filter(|l| !l.known.back) else { return };
            // (it had its body read after that, or there is something that only the Lua knows)
            let Some(hit) = l.cleared().and_then(|c| Hit::of(r, c, false)) else { return };
            let ip = str_of(&*(&raw const (*(*r).connection).addr_text));
            let ours = match hit.seen(ip) {
                Some(s) => s,
                None => match crate::verdict::before(r) {
                    Ok(crate::verdict::Before::Runs(runs)) => Seen::clean(ip, runs.partial()),
                    _ => return,
                },
            };
            let differ = [
                ("scan.ip", ours.ip == seen.ip),
                ("scan.waf", ours.waf == seen.waf),
                ("scan.rule", ours.rule == seen.rule),
                ("scan.tag", ours.tag == seen.tag),
            ];
            let names: Vec<&str> = differ.iter().filter(|(_, same)| !same).map(|(n, _)| *n).collect();
            crate::body::compared(r, &names);
        }
    }));
}

/// A hit that `cfm.lua` has, next to what it would have been here.
struct Compared {
    hit: Hit,
    at: usize,
    differ: Vec<String>,
}

unsafe extern "C" fn over(data: *mut c_void) {
    // SAFETY: the box that `cfm_hit_hold_v1` put there; the pool runs it once
    drop(unsafe { Box::from_raw(data as *mut Compared) });
}

/// # Safety
/// `r` is live, or over with its pool still there. What it gives is used in this call from nginx alone.
unsafe fn compared<'a>(r: *mut ngx_http_request_t) -> Option<&'a mut Compared> {
    // SAFETY: as above; nginx's list of clean-ups
    unsafe {
        let mut c = (*(*r).pool).cleanup;
        while !c.is_null() {
            let ours: unsafe extern "C" fn(*mut c_void) = over;
            if (*c).handler.is_some_and(|h| ptr::fn_addr_eq(h, ours)) {
                return ((*c).data as *mut Compared).as_mut();
            }
            c = (*c).next;
        }
        None
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the request the caller runs for. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_hit_hold_v1(r: *mut c_void) -> c_int {
    let r = r as *mut ngx_http_request_t;
    if r.is_null() {
        return 0;
    }
    // SAFETY: as above
    let held = catch_unwind(AssertUnwindSafe(|| unsafe {
        let text = crate::middle::noted(r)?;
        if r != (*r).main || !var(r, "arg_cfm_rt").is_empty() {
            return None;
        }
        let ip = address(str_of(&(*(*r).connection).addr_text))?;
        // (a test address is told of every time, and has a header of its own)
        if crate::node::held()?.tests(ip) || compared(r).is_some() {
            return None;
        }
        let hit = Hit::of(r, middle::learnt(text)?.cleared()?, false)?;
        hit.is()?;
        let c = ngx_pool_cleanup_add((*r).pool, 0);
        if c.is_null() {
            return None;
        }
        (*c).data = Box::into_raw(Box::new(Compared { hit, at: 0, differ: Vec::new() })) as *mut c_void;
        (*c).handler = Some(over);
        Some(())
    }));
    matches!(held, Ok(Some(()))).into()
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_hit_hold_v1`]'s; `text` and `key` are null or point to their bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_hit_said_v1(r: *mut c_void, what: c_int, text: *const u8, len: usize, key: *const u8, key_len: usize, secs: u32) {
    let r = r as *mut ngx_http_request_t;
    if r.is_null() {
        return;
    }
    // SAFETY: as above
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        let of = |p: *const u8, n: usize| -> &[u8] { if p.is_null() { &[] } else { core::slice::from_raw_parts(p, n) } };
        let (text, key) = (of(text, len), of(key, key_len));
        let Some(c) = compared(r) else { return };
        let addr = str_of(&*(&raw const (*(*r).connection).addr_text));
        let mut names: Vec<String> = Vec::new();
        let mut fields = |of: &str, ours: &[u8]| match fields_differ(ours, text) {
            Some(l) => names.extend(l.into_iter().map(|n| format!("{of}.{n}"))),
            None => names.push(of.into()),
        };
        let steps = c.hit.steps(None);
        match (what, steps.get(c.at)) {
            (1, Some(Step::Push(t))) => {
                if !text.is_empty() {
                    let (headers, fp) = (crate::waf::headers(r), fingerprint(r, c.hit.proxied));
                    fields("push", &t.push(&who(r, &headers, &fp)));
                }
                if t.key(addr) != key {
                    names.push("key".into());
                }
                if t.window(c.hit.node.push_secs) != secs {
                    names.push("window".into());
                }
            }
            (2, Some(Step::Refused(t))) => fields("observe", &t.refused(&who(r, &[], b""), 403)),
            (3, Some(Step::Sent)) => {
                if Doing::to(r) != text {
                    names.push("location".into());
                }
            }
            _ => names.push("order".into()),
        }
        c.at += 1;
        c.differ.extend(names);
    }));
}

/// The request is over: did `cfm.lua` do with its hit what this would have? `text` is `$cfm_middle`.
///
/// # Safety
/// `r` is over, in the log phase.
pub unsafe fn ended(r: *mut ngx_http_request_t, text: &[u8], (action, up, status): (&[u8], &[u8], u16)) {
    // SAFETY: as above
    unsafe {
        let Some(c) = compared(r) else { return };
        let Some(mut l) = middle::learnt(text) else { return };
        let Some(hit) = c.hit.is() else { return };
        let mut names = core::mem::take(&mut c.differ);
        // (an upload that ClamAV finds something in is refused before the daemon hears of the hit)
        let steps = if l.known.infected == Some(true) { 0 } else { c.hit.steps(None).len() };
        if c.at != steps {
            names.push("steps".into());
        }
        l.known.waf = Some(Waf::Hit(hit));
        match l.hold(action, up, status) {
            Held::Same => (),
            Held::Cut => return,
            Held::End(to, _) => names.push(format!("end:{to}")),
            Held::Fact(f) => names.push(f.into()),
            Held::Short(a) => names.push(format!("{a:?}")),
        }
        flow::hit(if names.is_empty() { flow::HIT_SAME } else { flow::HIT_DIFFER });
        let now = ngx_time() as i64;
        if !names.is_empty() && SAID.replace(now) != now {
            let (rule, show) = (c.hit.told().map_or(0, |t| t.by.id), crate::shared::safe);
            ngx_log_error!(
                NGX_LOG_WARN, (*(*r).connection).log, "[cfm] hit_differ in={} rule={} by=[{}] was=[{} {} {}]",
                names.join(","), rule, show(text), show(action), show(up), status
            );
        }
    }
}
