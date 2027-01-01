//! The WAF's verdict on a request without a body, which cfm-edge reads itself (NATIVE-FLOW.md, step 5.4 b): what
//! `cfm.lua` and its `cfm_waf_native_request.lua` give `cfm_waf_decide_v1` for the same request.
//!
//! Before a worker's Lua has told what the node sets for itself (`cfm_waf_config.lua`, by `cfm_waf_node_v1`), nobody
//! here knows it, and requests are `cfm.lua`'s:
//!
//! ```c
//! void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget);
//! ```
//!
//! after the last of them: is the WAF on, how many header lines are read, and how much of a body whose
//! type is not named: the engine reads the query by it too.
//!
//! A verdict with a hit is `cfm.lua`'s request, but where `$mode` is `all` (hit.rs). It is not judged twice (a login would count twice): the next
//! `cfm_waf_decide_v1` for the same request, with nothing of another between, is given this one ([`given`]).

use core::ffi::{c_int, c_void};
use core::ptr;
use std::cell::Cell;

use cfm_tables::{address, always_alone, never_alone};
use ngx::ffi::{ngx_http_request_t, ngx_pool_cleanup_add};

use crate::flow::{Left, var};
use crate::shared::str_of;
use crate::waf_excludes;
use crate::waf_judge::{Decide, Decision, cfm_waf_decide_v1};
use crate::waf_request::In;

/// What `cfm.lua` reads of a body at the most, and of one in a wider look (`body_scan_wide`): no matter without a
/// body, but the engine is told the same.
const BODY_CUT: usize = 32_768;
const LOGONLY: u32 = 1;
const BLOCK: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Said {
    /// the node's WAF is off, or it does not look at the node's own addresses
    Off,
    Excluded,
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
    static TOLD: Cell<Option<Told>> = const { Cell::new(None) };
    /// the request whose verdict is still the last one: its address and its connection's number
    static LAST: Cell<(usize, u64)> = const { Cell::new((0, 0)) };
}

/// See the module's text. In a worker's own thread.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_waf_told_v1(enabled: c_int, max_headers: u32, body_budget: u32) {
    TOLD.set(Some(Told { enabled: enabled != 0, max_headers, body_budget: body_budget as usize }));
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

/// An error: it is `cfm.lua`'s to ask, for that reason.
///
/// # Safety
/// `r` is live, in its worker's thread, and has no body.
pub unsafe fn verdict(r: *mut ngx_http_request_t, out: &mut Decision) -> Result<Said, Left> {
    LAST.set((0, 0));
    let told = TOLD.get().ok_or(Left::WafSettings)?;
    // SAFETY: as above; what is pointed to lives through the call
    unsafe {
        let (host, uri) = (var(r, "host"), str_of(&(*r).uri));
        if panel(host) {
            return Err(Left::Panel);
        }
        if !told.enabled {
            return Ok(Said::Off);
        }
        let ours = var(r, "cfm_geo_native") == b"on";
        let mut skip = Vec::new();
        let critical = match waf_excludes::said(r, host, uri, ours) {
            Some(cfm_waf::excludes::Said::All) => return Ok(Said::Excluded),
            Some(cfm_waf::excludes::Said::Runs { critical, rules }) => {
                skip.extend(rules.into_iter().map(|(id, mode)| cfm_waf::judge::Site::entry(id, mode)));
                critical
            }
            // not known (counted there): the Lua says so, and has every rule run
            None => return Err(Left::Excludes),
        };
        let addr = str_of(&(*(*r).connection).addr_text);
        let ip = address(addr).ok_or(Left::Lists)?;
        let t = crate::tables::tables().ok_or(Left::Lists)?;
        if always_alone(ip) || !never_alone(ip) && t.alone(ip).ok_or(Left::Lists)? {
            return Ok(Said::Off);
        }
        if told.max_headers != 0 && crate::waf::headers(r).len() > told.max_headers as usize {
            return Err(Left::Headers);
        }
        let key = cfm_tables::client(ip, Some(t));
        // as the Lua: no length was given, and the location does not hold a body back to measure it
        let no_length = var(r, "http_content_length").is_empty() && var(r, "cfm_body_buffered") != b"1";
        let input = In::without_body(
            &(*r).method_name,
            uri,
            str_of(&(*r).unparsed_uri),
            str_of(&(*r).args),
            host,
            var(r, "http_cookie"),
            (told.max_headers, no_length, told.body_budget, BODY_CUT),
            (addr, var(r, "realip_remote_addr"), t.proxy(ip).ok_or(Left::Lists)?),
        );
        let how = Decide::of(critical, &skip, key.as_deref().map_or(addr, str::as_bytes), BODY_CUT, (LOGONLY, BLOCK));
        if cfm_waf_decide_v1(r.cast(), &input, &how, ptr::from_mut(out)) != 0 {
            return Ok(Said::None);
        }
        if out.quiet() {
            return Ok(Said::Clean);
        }
        // (without it the Lua asks anew: a login that counts twice, no more)
        let end = ngx_pool_cleanup_add((*r).pool, 0);
        if !end.is_null() {
            (*end).handler = Some(ended);
            LAST.set(name(r));
        }
        Ok(Said::Hit)
    }
}
