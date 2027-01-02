//! The WAF's verdict on a request that cfm-edge does itself (NATIVE-FLOW.md, steps 5.4 b and 5.6): what
//! `cfm.lua` and its `cfm_waf_native_request.lua` give `cfm_waf_decide_v1` for the same request.
//!
//! What the node sets for its WAF is in the daemon's file (waf_settings.rs). Where an older CFM's does not say it, a worker's Lua tells it, and until
//! then nobody here knows it, and requests are `cfm.lua`'s:
//!
//! ```c
//! void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget);
//! void cfm_waf_budgets_v1(const uint32_t *of, size_t n);
//! void cfm_waf_headers_v1(int how);
//! ```
//!
//! after the last of them: is the WAF on, how many header lines are read, and how much of a body whose
//! type is not named: the engine reads the query by it too. And how much of one of each type, in this order: any other, a form, JSON, XML, multipart;
//! the sixth: how much the second look reads (`body_scan_wide`). Without these, a request that names a type is `cfm.lua`'s.
//! `how`, for cPanel's ports: what becomes of a request with more header lines than are read: 0 nothing, 1 it is logged, 2 refused (`max_header_lines_mode`); 1 before it is told.
//!
//! A verdict with a hit is `cfm.lua`'s request, but where `$mode` is `all` (hit.rs). It is not judged twice (a login would count twice): the next
//! `cfm_waf_decide_v1` for the same request, with nothing of another between, is given this one ([`given`]).

use core::ffi::{c_int, c_void};
use core::ptr;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

use cfm_flow::body::Budgets;
use cfm_flow::settings::Settings;
use cfm_tables::{address, always_alone, never_alone};
use ngx::ffi::{ngx_http_request_t, ngx_pool_cleanup_add};

use crate::flow::{Left, var};
use crate::shared::str_of;
use crate::waf_excludes;
use crate::waf_judge::{Decide, Decision, cfm_waf_decide_v1};
use crate::waf_request::In;
use crate::waf_settings;

/// What `cfm.lua` reads of a body at the most, and of one in a wider look (`body_scan_wide`).
pub const BODY_CUT: usize = 32_768;
const LOGONLY: u32 = 1;
const BLOCK: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Said {
    Clean,
    /// something matched, or the engine has a line to log: `cfm.lua` has it from here, or hit.rs
    Hit,
    /// it gave no verdict
    None,
}

#[derive(Clone, Copy)]
struct Told {
    enabled: bool,
    max_headers: u32,
    body_budget: usize,
}

thread_local! {
    /// for requests that name a type: [`cfm_waf_budgets_v1`]'s, and how far the second look goes
    static BUDGETS: Cell<Option<(Budgets, usize)>> = const { Cell::new(None) };
    static TOLD: Cell<Option<Told>> = const { Cell::new(None) };
    static HEADERS: Cell<c_int> = const { Cell::new(1) };
    /// the request whose verdict is still the last one: its address and its connection's number
    static LAST: Cell<(usize, u64)> = const { Cell::new((0, 0)) };
}

/// See the module's text. In a worker's own thread.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_waf_told_v1(enabled: c_int, max_headers: u32, body_budget: u32) {
    TOLD.set(Some(Told { enabled: enabled != 0, max_headers, body_budget: body_budget as usize }));
}

/// See the module's text.
///
/// # Safety
/// `of` points to `n` of them. In a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_budgets_v1(of: *const u32, n: usize) {
    if of.is_null() || n != 6 {
        return;
    }
    // SAFETY: as above
    let &[other, form, json, xml, multipart, wide] = unsafe { &*(of as *const [u32; 6]) };
    BUDGETS.set(Some((Budgets { other, form, json, xml, multipart }, wide as usize)));
}

/// See the module's text. In a worker's own thread.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_waf_headers_v1(how: c_int) {
    HEADERS.set(how);
}

/// What the node sets, by the daemon's file (waf_settings.rs), else as this worker's Lua told it.
fn told() -> Option<Told> {
    let of = |s: Settings| Told { enabled: s.enabled, max_headers: s.max_headers(), body_budget: s.budgets.other as usize };
    waf_settings::settings().map(of).or_else(|| TOLD.get()).or_else(|| waf_settings::no_file().map(of))
}

fn budgets() -> Option<(Budgets, usize)> {
    let of = |s: Settings| (s.budgets, s.wide as usize);
    waf_settings::settings().map(of).or_else(|| BUDGETS.get()).or_else(|| waf_settings::no_file().map(of))
}

fn more_headers() -> c_int {
    waf_settings::settings().map_or_else(|| HEADERS.get(), |s| waf_settings::more_headers(&s) as c_int)
}

/// Does this worker know what a request with a body needs?
pub fn knows_bodies() -> bool {
    budgets().is_some()
}

/// # Safety
/// `r` is live.
pub(crate) unsafe fn name(r: *mut ngx_http_request_t) -> (usize, u64) {
    // SAFETY: as above
    unsafe { (r as usize, (*(*r).connection).number as u64) }
}

/// The request ends: nobody may be given its verdict any more. Another one can have its place in memory, on the same connection.
unsafe extern "C" fn ended(_: *mut c_void) {
    LAST.set((0, 0));
}

/// Is the verdict that is held this request's? Once: whoever asks takes it, or is about to have another made.
///
/// # Safety
/// As [`name`]'s.
pub unsafe fn given(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    LAST.replace((0, 0)) == unsafe { name(r) }
}

/// The hosts whose names cPanel's own services go by (CFM's `cfm_panel_hosts.lua`): what else is asked about them is
/// the Lua's.
fn panel(host: &[u8]) -> bool {
    let first = host.split(|&c| c == b'.').next().unwrap_or_default();
    [&b"cpanel"[..], b"whm", b"webmail", b"webdisk", b"mail"].iter().any(|p| first.eq_ignore_ascii_case(p))
}

/// What is known of a site before a request's body is read.
pub enum Before {
    /// the node's WAF is off, or it does not look at the node's own addresses
    Off,
    Excluded,
    Runs(Runs),
}

pub struct Runs {
    /// the site's owner switched it off: what has a name only
    critical: bool,
    /// what the site sets for itself, as the engine reads it
    skip: Vec<u32>,
}

impl Runs {
    /// Not all of the rules.
    pub fn partial(&self) -> bool {
        self.critical || !self.skip.is_empty()
    }
}

/// What was read of a request's body, and what this module says of it.
#[derive(Clone, Copy, Default)]
pub struct Body<'a> {
    /// the first of it, `BODY_CUT` at the most; empty too where it was not read
    pub first: &'a [u8],
    /// it was read, or there is a length: nothing goes on that nobody measured
    pub read: bool,
    /// as `$cfm_waf_hits` and `$cfm_body_facts` have them
    pub hits: Option<&'a [u8]>,
    pub facts: Option<&'a [u8]>,
}

/// An error: it is `cfm.lua`'s to ask, for that reason. Nothing is counted yet.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn before(r: *mut ngx_http_request_t) -> Result<Before, Left> {
    let told = told().ok_or(Left::WafSettings)?;
    // SAFETY: as above; what is pointed to lives through the call
    unsafe {
        let (host, uri) = (var(r, "host"), str_of(&(*r).uri));
        if panel(host) {
            return Err(Left::Panel);
        }
        if !told.enabled {
            return Ok(Before::Off);
        }
        let ours = var(r, "cfm_geo_native") == b"on";
        let runs = match waf_excludes::said(r, host, uri, ours) {
            Some(cfm_waf::excludes::Said::All) => return Ok(Before::Excluded),
            Some(cfm_waf::excludes::Said::Runs { critical, rules }) => {
                Runs { critical, skip: rules.into_iter().map(|(id, mode)| cfm_waf::judge::Site::entry(id, mode)).collect() }
            }
            // not known (counted there): the Lua says so, and has every rule run
            None => return Err(Left::Excludes),
        };
        let ip = address(str_of(&(*(*r).connection).addr_text)).ok_or(Left::Lists)?;
        let t = crate::tables::tables().ok_or(Left::Lists)?;
        if always_alone(ip) || !never_alone(ip) && t.alone(ip).ok_or(Left::Lists)? {
            return Ok(Before::Off);
        }
        if told.max_headers != 0 && crate::waf::headers(r).len() > told.max_headers as usize {
            return Err(Left::Headers);
        }
        Ok(Before::Runs(runs))
    }
}

/// The engine's question about `r`, for `f`.
///
/// # Safety
/// As [`before`]'s.
unsafe fn question<T>(r: *mut ngx_http_request_t, runs: &Runs, body: &Body, f: impl FnOnce(&In, &Decide) -> T) -> Result<T, Left> {
    let told = told().ok_or(Left::WafSettings)?;
    // SAFETY: as above; what is pointed to lives through the call
    unsafe {
        let addr = str_of(&(*(*r).connection).addr_text);
        let ip = address(addr).ok_or(Left::Lists)?;
        let t = crate::tables::tables().ok_or(Left::Lists)?;
        let key = cfm_tables::client(ip, Some(t));
        // as the Lua: no length was given, and the location does not hold a body back to measure it
        let no_length = !body.read && var(r, "http_content_length").is_empty() && var(r, "cfm_body_buffered") != b"1";
        let budget = match type_of(r) {
            b"" => told.body_budget,
            ctype => budgets().ok_or(Left::WafSettings)?.0.of(ctype) as usize,
        };
        // (without a body there is no second look)
        let wide = budgets().map_or(BODY_CUT, |b| b.1.min(BODY_CUT));
        let input = In::of(
            &(*r).method_name,
            str_of(&(*r).uri),
            str_of(&(*r).unparsed_uri),
            str_of(&(*r).args),
            var(r, "host"),
            var(r, "http_cookie"),
            (told.max_headers, no_length, budget, BODY_CUT),
            (addr, var(r, "realip_remote_addr"), t.proxy(ip).ok_or(Left::Lists)?),
            (body.first, body.facts),
        );
        let how = Decide::of(runs.critical, &runs.skip, key.as_deref().map_or(addr, str::as_bytes), wide, (LOGONLY, BLOCK), body.hits);
        Ok(f(&input, &how))
    }
}

/// On cPanel's ports (panel.rs).
pub struct Panel {
    /// None: there is no verdict
    pub said: Option<Said>,
    /// it has more header lines than are read: 0 no, or nobody minds; 1 that is logged; 2 refused
    pub headers: c_int,
}

/// Is the node's WAF off? None: this worker was not told yet what the node sets.
pub fn is_off() -> Option<bool> {
    told().map(|t| !t.enabled)
}

/// The engine's question there, for `f`: no site sets anything, and nobody reads a body.
///
/// # Safety
/// As [`before`]'s.
pub unsafe fn panel_question<T>(r: *mut ngx_http_request_t, f: impl FnOnce(&In, &Decide) -> T) -> Option<T> {
    let told = told()?;
    // SAFETY: as above; what is pointed to lives through the call
    unsafe {
        let addr = str_of(&(*(*r).connection).addr_text);
        let (ip, t) = (address(addr), crate::tables::tables());
        let key = ip.and_then(|ip| cfm_tables::client(ip, t));
        let budget = match type_of(r) {
            b"" => told.body_budget,
            ctype => budgets()?.0.of(ctype) as usize,
        };
        let wide = budgets().map_or(BODY_CUT, |b| b.1.min(BODY_CUT));
        let input = In::of(
            &(*r).method_name,
            str_of(&(*r).uri),
            b"",
            str_of(&(*r).args),
            crate::panel::host(var(r, "host")),
            var(r, "http_cookie"),
            (told.max_headers, false, budget, BODY_CUT),
            (addr, addr, ip.zip(t).and_then(|(ip, t)| t.proxy(ip)) == Some(true)),
            (b"", None),
        )
        .unread();
        let how = Decide::of(false, &[], key.as_deref().map_or(addr, str::as_bytes), wide, (LOGONLY, BLOCK), None);
        Some(f(&input, &how))
    }
}

/// The verdict there. `compared`: the Lua is to have the same one, whatever it is: what it counts is counted.
///
/// # Safety
/// As [`before`]'s.
pub unsafe fn at_panel(r: *mut ngx_http_request_t, compared: bool, out: &mut Decision) -> Option<Panel> {
    LAST.set((0, 0));
    let told = told()?;
    // SAFETY: as above
    unsafe {
        let many = told.max_headers != 0 && crate::waf::headers(r).len() > told.max_headers as usize;
        let headers = if many { more_headers() } else { 0 };
        let ask = |input: &In, how: &Decide| {
            ASKS.set(true);
            let rc = cfm_waf_decide_v1(r.cast(), input, how, ptr::from_mut(out));
            ASKS.set(false);
            rc
        };
        if panel_question(r, ask)? != 0 {
            return Some(Panel { said: None, headers });
        }
        if compared {
            hold(r);
        }
        Some(Panel { said: Some(if out.quiet() { Said::Clean } else { Said::Hit }), headers })
    }
}

/// The next to ask about this request is given the last verdict. Without memory it has another made: a login that counts twice, no more.
///
/// # Safety
/// As [`name`]'s.
unsafe fn hold(r: *mut ngx_http_request_t) {
    // SAFETY: as above
    unsafe {
        let end = ngx_pool_cleanup_add((*r).pool, 0);
        if !end.is_null() {
            (*end).handler = Some(ended);
            LAST.set(name(r));
        }
    }
}

/// Is what the engine is being asked just now cfm-edge's own question?
pub fn asks_itself() -> bool {
    ASKS.get()
}

/// The type that the request names, as the Lua reads it: the first line that is not empty.
///
/// # Safety
/// As [`before`]'s.
unsafe fn type_of<'a>(r: *mut ngx_http_request_t) -> &'a [u8] {
    // SAFETY: as above
    let all = unsafe {
        if (*r).headers_in.content_type.is_null() {
            return b"";
        }
        crate::waf::headers(r)
    };
    all.iter().filter(|h| h.0.eq_ignore_ascii_case(b"content-type")).map(|h| h.1.trim_ascii()).find(|v| !v.is_empty()).unwrap_or_default()
}

/// An error: as [`before`]'s. What it counts (logins) is counted.
///
/// # Safety
/// As [`before`]'s.
pub unsafe fn verdict(r: *mut ngx_http_request_t, runs: &Runs, body: &Body, out: &mut Decision) -> Result<Said, Left> {
    LAST.set((0, 0));
    // SAFETY: as above
    unsafe {
        let ask = |input: &In, how: &Decide| {
            ASKS.set(true);
            let rc = cfm_waf_decide_v1(r.cast(), input, how, ptr::from_mut(out));
            ASKS.set(false);
            rc
        };
        if question(r, runs, body, ask)? != 0 {
            return Ok(Said::None);
        }
        if out.quiet() {
            return Ok(Said::Clean);
        }
        hold(r);
        Ok(Said::Hit)
    }
}

thread_local! {
    /// what the engine is being asked just now is cfm-edge's own question
    static ASKS: Cell<bool> = const { Cell::new(false) };
}

/// The Lua asks the engine about a request with a body (NATIVE-FLOW.md, step 5.6 a): is it what would be asked here? `differ` has the names of what
/// is not the same of the two questions.
///
/// # Safety
/// As [`before`]'s.
pub(crate) unsafe fn compare(r: *mut ngx_http_request_t, differ: impl FnOnce(&In, &Decide) -> Vec<&'static str>) {
    if ASKS.get() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: as above
        unsafe {
            let Some(text) = crate::middle::noted(r) else { return };
            // (one that came back has its body from elsewhere)
            if r != (*r).main || text.split(|&c| c == b' ').any(|w| w == b"B") || !crate::body::has(r) {
                return;
            }
            // (it lacks something: it would leave the request to the Lua)
            let Ok(before) = before(r) else { return };
            let Before::Runs(runs) = before else { return crate::body::compared(r, &["off"]) };
            let read = crate::body::wanted(r);
            let mut names = Vec::new();
            if read == (*r).request_body.is_null() && !crate::get::had(r) {
                names.push("read");
            }
            let first = if read { crate::body::first(r) } else { Default::default() };
            if let Ok(all) = question(r, &runs, &crate::body::told(r, &first, read), differ) {
                names.extend(all);
                crate::body::compared(r, &names);
            }
        }
    }));
}
