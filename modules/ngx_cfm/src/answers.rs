//! What is done with an answer of a site with the page cache on, and the header that shows it (NATIVE-FLOW.md, "Step 6"): may nginx store it
//! (`$cfm_sc_unsafe`), which cookies leave it, for how long is it good, does the old copy go. CFM's `cfm_cache.lua` did it
//! (`micro_setcookie_filter`, `observe`) by asking cache.rs. The rules are the `cfm_cache` crate's (`store`, `set_cookie`, `answered`).
//!
//! By the variable `$cfm_cache_answers`, from a `map` by host:
//!
//! - `on`: it is done here, and the variable is then `done`, so the Lua, whose filter comes after this one, stands back.
//! - `compare`: nothing changes. What would be done is worked out before the Lua's filter, and held against what it did once it is through.
//! - anything else: nothing. So it is without the variable, and then there is no filter at all.
//!
//! **There is no directive, on purpose**: a configuration with the `map` is a good one for a cfm-edge from before this too, which never
//! says `done`, and its Lua goes on as it did.
//!
//! It acts where the configuration has set `$cfm_sc_unsafe` for the request, which is the server with the page cache's locations.
//!
//! **In doubt nothing is stored and the visitor is served**: `$cfm_sc_unsafe` is "1" before anything is asked, and a panic leaves it so. A copy
//! that nothing can be said of loses every cookie but the edge's own, for they are another visitor's.
//!
//! nginx asks `proxy_no_cache` after all header filters, and what it stores are the headers as the site sent them: a line that is taken out
//! here is out of this answer alone, and one that the edge added never is in the copy. So each copy is stripped again as it is given.
//!
//! **The pages that cannot be stored** are written down by cache.rs' log handler, whoever asked, in the one memory that both sides read.

use core::cell::Cell;
use core::fmt::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering::Relaxed};

use cfm_cache::answered::{Deed, From, Look, deed, version};
use ngx::ffi::{
    NGX_HTTP_CACHE_EXPIRED, NGX_HTTP_CACHE_MISS, NGX_LOG_ERR, NGX_LOG_WARN, ngx_conf_t, ngx_hash_key_t, ngx_http_get_variable_index,
    ngx_http_output_header_filter_pt, ngx_http_request_t, ngx_http_top_header_filter, ngx_http_upstream_state_t, ngx_http_variable_t, ngx_int_t,
    ngx_str_t, ngx_table_elt_t, ngx_time,
};
use ngx::http::{HttpModuleMainConf, NgxHttpCoreModule};
use ngx::ngx_log_error;

use crate::cache::{self, CONF, EDGE, GEN, Judged, KEY_MARK, PAGES, UNSAFE, VARS, WHY};
use crate::flow::{self, var};
use crate::shared::str_of;

const MODE: &str = "cfm_cache_answers";
/// What `on` becomes once an answer is done here: CFM's `cfm_cache.lua` reads it.
const DONE: &[u8] = b"done";
/// Who may see the header asks with this one.
const ASKS: &str = "x-cfm-cache-debug";
const SHOWS: &str = "X-CFM-Cache";

/// The configuration that this process runs has the variable.
static ON: AtomicBool = AtomicBool::new(false);
/// `$cfm_cache_answers`, `$cfm_upstream`
static MODE_AT: AtomicIsize = AtomicIsize::new(-1);
static UP_AT: AtomicIsize = AtomicIsize::new(-1);

static mut NEXT: ngx_http_output_header_filter_pt = None;

/// The filter, where the configuration has the variable: before cfm-edge's other ones are, so that it comes behind them (a cookie
/// that `cfm_clear_guard` takes out is none), and in front of the Lua's. None: no memory.
///
/// # Safety
/// `cf` is the http block being finished, before its variables are.
pub unsafe fn install(cf: *mut ngx_conf_t) -> Option<bool> {
    // SAFETY: as above; the master's only thread. `variables_keys` has the configuration's variables until the block is done
    unsafe {
        let core = NgxHttpCoreModule::main_conf(&*cf)?;
        let keys = core.variables_keys.as_ref().map(|k| &k.keys);
        let there = keys.is_some_and(|k| {
            !k.elts.is_null() && core::slice::from_raw_parts(k.elts as *const ngx_hash_key_t, k.nelts).iter().any(|k| str_of(&k.key) == MODE.as_bytes())
        });
        if !there {
            return Some(false);
        }
        if ngx_http_get_variable_index(cf, &mut ngx_str_t { len: MODE.len(), data: MODE.as_ptr() as *mut u8 }) < 0 {
            return None;
        }
        NEXT = ngx_http_top_header_filter;
        ngx_http_top_header_filter = Some(header_filter);
        Some(true)
    }
}

/// In a new worker, `all` its configuration's variables by their index.
pub fn init_worker(all: &[ngx_http_variable_t]) {
    let at = |name: &str| all.iter().position(|v| str_of(&v.name) == name.as_bytes()).map_or(-1, |i| i as isize);
    MODE_AT.store(at(MODE), Relaxed);
    UP_AT.store(at("cfm_upstream"), Relaxed);
}

/// In a new process: whether the configuration it runs has the filter.
pub fn start(on: bool) {
    ON.store(on, Relaxed);
}

// ---- the counts ----------------------------------------------------------------------------

const COUNTS: [&str; 10] = ["storable", "kept_out", "copies", "trials", "looks", "failed", "none", "same", "differ", "cookies_out"];
const STORABLE: usize = 0;
const KEPT_OUT: usize = 1;
const COPIES: usize = 2;
const TRIALS: usize = 3;
const LOOKS: usize = 4;
/// a panic
const FAILED: usize = 5;
/// there were no policies to ask
const NONE: usize = 6;
const SAME: usize = 7;
const DIFFER: usize = 8;
const COOKIES_OUT: usize = 9;

/// Of all workers (in cache.rs' memory): of what is done here, and two of the comparison.
#[derive(Default)]
#[repr(C)]
pub struct Counts {
    n: [AtomicU64; COUNTS.len()],
    failed_at: AtomicU64,
    none_at: AtomicU64,
    differ_at: AtomicU64,
}

fn count(what: usize, by: u64) {
    if let Some(c) = cache::answers() {
        c.n[what].fetch_add(by, Relaxed);
        let at = match what {
            FAILED => &c.failed_at,
            NONE => &c.none_at,
            DIFFER => &c.differ_at,
            _ => return,
        };
        at.store(ngx_time() as u64, Relaxed);
    }
}

/// The part of the module's status.
pub fn status(o: &mut String) {
    let on = ON.load(Relaxed);
    let _ = write!(o, r#"{{"state":"{}""#, if on { "on" } else { "off" });
    if let Some(c) = cache::answers().filter(|_| on) {
        for (name, n) in COUNTS.iter().zip(&c.n) {
            let _ = write!(o, r#","{name}":{}"#, n.load(Relaxed));
        }
        for (name, n) in [("failed_at", &c.failed_at), ("none_at", &c.none_at), ("differ_at", &c.differ_at)] {
            let _ = write!(o, r#","{name}":{}"#, n.load(Relaxed));
        }
    }
    o.push('}');
}

thread_local! {
    /// when something was last said in the log: that it failed, that the two differ
    static SAID: [Cell<i64>; 2] = const { [Cell::new(0), Cell::new(0)] };
    static DID: Cell<Did> = const { Cell::new(Did::new()) };
}

fn say_now(which: usize, every: i64) -> bool {
    let now = ngx_time() as i64;
    SAID.with(|s| (now - s[which].get() >= every).then(|| s[which].set(now)).is_some())
}

/// What an answer may have could not be worked out: it is not stored.
///
/// # Safety
/// `r` is live.
pub unsafe fn failed(r: *mut ngx_http_request_t) {
    count(FAILED, 1);
    if say_now(0, 60) {
        // SAFETY: as above
        let log = unsafe { (*(*r).connection).log };
        ngx_log_error!(NGX_LOG_ERR, log, "[cfm] cfm_cache_answers: a fault while an answer was looked at; it is not stored, and its visitor has it (said once a minute)");
    }
}

// ---- what the Lua did ------------------------------------------------------------------------

/// What the Lua's filter asked of cache.rs for the answer that is being compared.
#[derive(Clone, Copy, Default)]
struct Did {
    asked: u32,
    version: i64,
    strip: bool,
    code: i32,
    keep: i64,
    old: i64,
    drop: bool,
}

impl Did {
    const fn new() -> Did {
        Did { asked: 0, version: 0, strip: false, code: 0, keep: 0, old: 0, drop: false }
    }
}

fn did(f: impl FnOnce(&mut Did)) {
    let mut d = DID.get();
    f(&mut d);
    DID.set(d);
}

pub fn asked(version: i64, strip: bool, code: i32) {
    did(|d| (d.asked, d.version, d.strip, d.code) = (d.asked + 1, version, strip, code));
}
pub fn kept(secs: i64) {
    did(|d| d.keep = secs);
}
pub fn aged(secs: i64) {
    did(|d| d.old = secs);
}
pub fn dropped() {
    did(|d| d.drop = true);
}

// ---- the answer --------------------------------------------------------------------------------

/// What there is to do about an answer.
#[derive(Clone, Copy)]
struct What {
    /// it came by way of the page cache
    page: bool,
    /// of a site on trial: only whether it could have been stored
    trial: bool,
    /// someone asks for the header
    look: bool,
}

/// A variable that the configuration has set for this request; empty where it did not (to ask nginx for one would be a warning in the log).
///
/// # Safety
/// `r` is live, in its worker's thread; used before the variable is set again.
unsafe fn had<'a>(r: *mut ngx_http_request_t, at: isize) -> Option<&'a [u8]> {
    if at < 0 {
        return None;
    }
    // SAFETY: as above; the index is the configuration's
    unsafe {
        let v = (*r).variables.add(at as usize);
        ((*v).valid() != 0).then(|| flow::text(v))
    }
}

/// # Safety
/// As [`had`]'s.
unsafe fn ours<'a>(r: *mut ngx_http_request_t, which: usize) -> &'a [u8] {
    // SAFETY: as above
    unsafe { had(r, VARS[which].load(Relaxed)) }.unwrap_or_default()
}

/// None for nearly every answer: there is nothing to do.
///
/// # Safety
/// `r` is live, in a header filter.
unsafe fn what(r: *mut ngx_http_request_t) -> Option<What> {
    // SAFETY: as above
    unsafe {
        had(r, VARS[UNSAFE].load(Relaxed))?;
        let u = (*r).upstream.as_ref();
        let tried = (*r).upstream_states.as_ref().filter(|t| t.nelts > 0);
        // (an answer of the edge's own has neither)
        let any = tried.is_some() || u.is_some_and(|u| u.cache_status() != 0);
        let page = any && had(r, UP_AT.load(Relaxed)) == Some(PAGES);
        let trial = any
            && !page
            && ours(r, WHY) == b"trial"
            && tried.is_some_and(|t| t.nelts == 1 && (*(t.elts as *const ngx_http_upstream_state_t)).status == 200);
        let w = What { page, trial, look: asks(r) && ours_to_see(r) };
        (w.page || w.trial || w.look).then_some(w)
    }
}

/// Does the request have the header that asks?
///
/// # Safety
/// `r` is live.
unsafe fn asks(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above; nginx's list, parts of `nelts` elements each
    unsafe {
        let mut part: *const _ = &raw const (*r).headers_in.headers.part;
        while !part.is_null() {
            let all = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts as usize {
                let h = &*all.add(i);
                if h.key.len == ASKS.len() && h.value.len > 0 && h.hash != 0 && cache::named(h, ASKS) {
                    return true;
                }
            }
            part = (*part).next;
        }
        false
    }
}

unsafe extern "C" fn header_filter(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a live request whose headers are about to go out; NEXT is the filter that was first
    // before
    unsafe {
        let next = || match NEXT {
            Some(next) => next(r),
            None => ngx::core::Status::NGX_ERROR.into(),
        };
        // (without that memory nobody here remembers a page that cannot be stored, and CFM's Lua does: then all of it is the Lua's)
        let Some(w) = what(r).filter(|_| cache::answers().is_some()) else { return next() };
        let at = MODE_AT.load(Relaxed) as ngx_int_t;
        match if at < 0 { b"" } else { flow::indexed(r, at) } {
            // (an old copy at once and the fetch behind it share their variables)
            b"on" | DONE => {
                flow::set(r, at, DONE);
                // (what can go wrong is caught where it is known what to do about it: this is for the rest)
                if catch_unwind(AssertUnwindSafe(|| act(r, w))).is_err() {
                    if w.page {
                        flow::set(r, VARS[UNSAFE].load(Relaxed) as ngx_int_t, b"1");
                    }
                    failed(r);
                }
                next()
            }
            b"compare" => {
                let plan = catch_unwind(AssertUnwindSafe(|| Plan::of(r, w))).ok().filter(|p| !p.failed());
                DID.set(Did::new());
                let rc = next();
                // (the headers went out, and the request lives until who sent them is done with it)
                if let Some(p) = plan {
                    let _ = catch_unwind(AssertUnwindSafe(|| p.hold(r)));
                }
                rc
            }
            _ => next(),
        }
    }
}

/// An answer of the page cache, and what follows for it.
struct Page {
    version: i64,
    judged: Judged,
    from: From,
    deed: Deed,
}

impl Page {
    /// # Safety
    /// `r` is live, in a header filter.
    unsafe fn of(r: *mut ngx_http_request_t) -> Page {
        // SAFETY: as above
        unsafe {
            let version = version(ours(r, GEN), KEY_MARK);
            let judged = Judged::of(r, version, ours(r, EDGE));
            let from = match (*r).upstream.as_ref().map_or(0, |u| u.cache_status() as u32) {
                NGX_HTTP_CACHE_MISS => From::Miss,
                NGX_HTTP_CACHE_EXPIRED => From::Expired,
                _ => From::Other,
            };
            let deed = deed(from, cache::last_status(r), judged.said().as_ref());
            Page { version, judged, from, deed }
        }
    }

    /// # Safety
    /// As [`Page::of`]'s, and nothing was done since.
    unsafe fn act(&self, r: *mut ngx_http_request_t) {
        // SAFETY: as above
        unsafe {
            self.judged.strip();
            let d = &self.deed;
            if d.clear {
                flow::set(r, VARS[UNSAFE].load(Relaxed) as ngx_int_t, b"");
            }
            if d.keep.is_some_and(|secs| cache::keep_for(r, secs as i64)) {
                d.old.map(|secs| cache::old_for(r, secs as i64));
            }
            if d.drop {
                cache::drop_old(r);
            }
            self.judged.remember(r);
        }
        match (self.judged.unsaid(), self.from, self.judged.stored().is_ok()) {
            (true, ..) if self.judged.failed => (),
            (true, ..) => count(NONE, 1),
            (_, From::Other, _) => count(COPIES, 1),
            (.., true) => count(STORABLE, 1),
            _ => count(KEPT_OUT, 1),
        }
        if !self.judged.goes.is_empty() {
            count(COOKIES_OUT, self.judged.goes.len() as u64);
        }
    }
}

/// Of a site on trial: the policy's version, what was said, and the log line's word where it could not have been stored.
///
/// # Safety
/// As [`Page::of`]'s.
unsafe fn tried(r: *mut ngx_http_request_t) -> (i64, Judged, Option<String>) {
    // SAFETY: as above
    unsafe {
        let version = version(ours(r, GEN), KEY_MARK);
        let j = Judged::of(r, version, ours(r, EDGE));
        let why = match (&j.out, j.stored()) {
            (Some(_), Err(why)) => Some(format!("uncacheable:{why}")).map(|mut s| {
                // (a token: ASCII)
                s.truncate(80);
                s
            }),
            _ => None,
        };
        (version, j, why)
    }
}

/// Is it one of CFM's own: the box, its addresses, `IGNORE_IPS`, `IGNORE_NETS`? Nobody else sees the header.
///
/// # Safety
/// `r` is live.
unsafe fn ours_to_see(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above; the connection's own string
    unsafe {
        let ip = str_of(&(*(*r).connection).addr_text);
        // (bit 0: it is left alone)
        crate::tables::cfm_tables_addr_v1(ip.as_ptr(), ip.len()) & 1 != 0
    }
}

/// The header's text; None: none (`SITE_CACHE = 0`, a site without a policy).
///
/// # Safety
/// As [`Page::of`]'s.
unsafe fn shown(r: *mut ngx_http_request_t, page: Option<&Page>) -> Option<String> {
    // SAFETY: as above
    unsafe {
        if crate::node::held().and_then(|n| n.whole()).is_some_and(|n| !n.cache) {
            return None;
        }
        let Some(ps) = cache::worker().and_then(crate::watch::Watch::held) else { return Some("not-reported".into()) };
        let (p, v, what) = cache::asked(ps, r)?;
        let on = p.page.is_some();
        let way = had(r, UP_AT.load(Relaxed)) == Some(PAGES);
        let why = match what {
            Err(why) => Some(why),
            Ok(()) => cache::marked(r).map(|w| String::from_utf8_lossy(&w).into_owned()),
        };
        let why = why.or_else(|| (ours(r, CONF) != b"1" || !way && cache::cfm_request_internal(r) != 0).then(|| "location".into()));
        let fetched = page.filter(|p| p.from != From::Other);
        let text = Look {
            asset: p.asset,
            page: on.then(|| (p.page.map_or(0, cfm_cache::lifetime), p.old)),
            version: if on { v } else { p.version_of(str_of(&(*r).uri)) },
            status: var(r, "upstream_cache_status"),
            stored: fetched.map(|p| p.judged.stored()),
            why: why.as_deref(),
        };
        Some(text.text())
    }
}

/// `on`.
///
/// # Safety
/// `r` is live, in a header filter.
unsafe fn act(r: *mut ngx_http_request_t, w: What) {
    // SAFETY: as above; what is set is static, or in the request's pool
    unsafe {
        let mut page = None;
        if w.page {
            // first of all: whatever comes now, nothing is stored without a word
            flow::set(r, VARS[UNSAFE].load(Relaxed) as ngx_int_t, b"1");
            let p = Page::of(r);
            p.act(r);
            page = Some(p);
        }
        if w.trial {
            let (_, j, why) = tried(r);
            if let Some(why) = why.and_then(|w| flow::keep(r, &[w.as_bytes()])) {
                flow::set(r, VARS[WHY].load(Relaxed) as ngx_int_t, why);
            }
            j.remember(r);
            if j.unsaid() && !j.failed {
                count(NONE, 1);
            }
            count(TRIALS, 1);
        }
        if w.look {
            match catch_unwind(AssertUnwindSafe(|| shown(r, page.as_ref()))) {
                Ok(Some(text)) => {
                    show(r, &text);
                    count(LOOKS, 1);
                }
                Ok(None) => (),
                Err(_) => failed(r),
            }
        }
    }
}

/// Is it that header? By its very name: `x_cfm_cache` is another one, the site's, and the Lua leaves it too.
fn shows(h: &ngx_table_elt_t) -> bool {
    str_of(&h.key).eq_ignore_ascii_case(SHOWS.as_bytes())
}

/// The header, alone of its name.
///
/// # Safety
/// As [`act`]'s.
unsafe fn show(r: *mut ngx_http_request_t, text: &str) {
    // SAFETY: as above
    unsafe {
        for h in cache::lines(&raw const (*r).headers_out.headers.part) {
            if shows(h) {
                h.hash = 0;
            }
        }
        flow::header(r, SHOWS, text.as_bytes(), "x-cfm-cache");
    }
}

// ---- compare ----------------------------------------------------------------------------------

/// What would be done.
struct Plan {
    page: Option<Page>,
    trial: Option<(i64, Judged, Option<String>)>,
    /// what the header will be, whoever sent it
    look: Option<Option<Vec<u8>>>,
    /// the answer's `Set-Cookie` lines before the Lua
    lines: Vec<*mut ngx_table_elt_t>,
}

/// # Safety
/// As [`act`]'s.
unsafe fn header_now(r: *mut ngx_http_request_t) -> Option<Vec<u8>> {
    // SAFETY: as above
    unsafe { cache::lines(&raw const (*r).headers_out.headers.part).iter().find(|h| shows(h)).map(|h| str_of(&h.value).to_vec()) }
}

impl Plan {
    /// # Safety
    /// As [`act`]'s.
    unsafe fn of(r: *mut ngx_http_request_t, w: What) -> Plan {
        // SAFETY: as above
        unsafe {
            let page = w.page.then(|| Page::of(r));
            let look = w.look.then(|| shown(r, page.as_ref()).map(String::into_bytes).or_else(|| header_now(r)));
            let all = || cache::lines(&raw const (*r).headers_out.headers.part).into_iter();
            Plan {
                trial: w.trial.then(|| tried(r)),
                look,
                lines: if w.page { all().filter(|h| cache::named(h, "set-cookie")).map(|h| h as *mut _).collect() } else { Vec::new() },
                page,
            }
        }
    }

    fn failed(&self) -> bool {
        self.page.as_ref().is_some_and(|p| p.judged.failed) || self.trial.as_ref().is_some_and(|t| t.1.failed)
    }

    /// The Lua is through: is it as it would have been here?
    ///
    /// # Safety
    /// `r` is live, its headers just sent.
    unsafe fn hold(&self, r: *mut ngx_http_request_t) {
        let did = DID.get();
        let mut other: Vec<&str> = Vec::new();
        let mut is = |name, same: bool| {
            if !same {
                other.push(name);
            }
        };
        // SAFETY: as above; the lines are of the request's list, which never moves one
        unsafe {
            is("asked", did.asked == u32::from(self.page.is_some() || self.trial.is_some()));
            if let Some(p) = self.page.as_ref().filter(|_| did.asked > 0) {
                let d = &p.deed;
                let secs = |s: Option<u64>| s.map_or(0, |s| s as i64);
                is("version", did.version == p.version);
                is("strip", did.strip);
                is("answer", did.code == p.judged.code);
                is("store", ours(r, UNSAFE) == if d.clear { &b""[..] } else { b"1" });
                is("keep", did.keep == secs(d.keep));
                // (asked for only where the first was done)
                is("old", did.old == if cache::fetched(r).is_some() { secs(d.old) } else { 0 });
                is("drop", did.drop == d.drop);
                is("cookies", self.lines.iter().all(|&h| ((*h).hash == 0) == p.judged.goes.contains(&h)));
            }
            if let Some((version, j, why)) = self.trial.as_ref().filter(|_| did.asked > 0) {
                is("version", did.version == *version);
                is("strip", !did.strip);
                is("answer", did.code == j.code);
                is("why", ours(r, WHY) == why.as_ref().map_or(&b"trial"[..], |w| w.as_bytes()));
            }
            if let Some(text) = &self.look {
                is("header", header_now(r) == *text);
            }
            if other.is_empty() {
                count(SAME, 1);
                return;
            }
            count(DIFFER, 1);
            if say_now(1, 1) {
                // (names and numbers of ours, nothing of the site's or the visitor's)
                let (mut want, mut had) = (String::new(), String::new());
                if let Some(p) = &self.page {
                    let _ = write!(want, "{} {} {:?}", p.version, p.judged.code, p.deed);
                }
                let _ = write!(had, "{} {} keep={} old={} drop={}", did.version, did.code, did.keep, did.old, did.drop);
                ngx_log_error!(NGX_LOG_WARN, (*(*r).connection).log, "[cfm] answer_differ {} edge=[{}] lua=[{}]", other.join(","), want, had);
            }
        }
    }
}

const _: () = assert!(align_of::<Counts>() <= 8);
