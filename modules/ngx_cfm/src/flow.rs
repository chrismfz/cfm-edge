//! `cfm_flow`: a request's way through the edge, natively (NATIVE-FLOW.md).
//!
//! `cfm_flow front $mode;` (server and location, inherited; `off` in a location that `cfm.lua` does not run for): the first steps of
//! `cfm.lua`, in the order `cfm_tables::front` has. `$mode` is a variable, so that a `map` can say it by host:
//!
//! - `on`: a request that ends here (refused, or to the site unchecked) meets no Lua. Any other goes on to `cfm.lua`, and `$cfm_flow`
//!   says what it need not ask again: `on:` or `held:` (a crawler whose site is under lockdown), then the fingerprint's challenge.
//! - `compare`: nothing changes, and `$cfm_flow` is `=` and the verdict's word. The Lua says by [`cfm_flow_compared_v1`] whether its own is
//!   the same.
//! - anything else: nothing is done, and `$cfm_flow` stays empty. So it does for what is left to the Lua whole: a URL with the challenge
//!   page's `cfm_nc`, which has to be taken out first, a crawler that may get a page from the cache, and a panic here.
//!
//! `cfm_flow static @writes;` (a location, not inherited, nor does one inside it have the front) is for the static files of CFM's
//! configuration, which its `cfm.lua` never saw. In this order:
//!
//! - **A banned client that comes through a trusted proxy is refused** (403): nft, which drops the others, sees only the
//!   proxy's address. The ban is the daemon's (`cfm_tables`); where it is only to be logged, the request goes on.
//! - **What is not a read leaves for `@writes`**, where everything runs: a site that sends unknown files to PHP would get its
//!   body unseen. So does the GET that puts back a challenged POST (`cfm_rt`).
//! - **A site's static files may come from the cache** where its policy says so (`cfm_cache_policy`): `$cfm_cache_skip` is then "0"
//!   and `$cfm_cache_gen` the policy's version. Else both stay as the configuration set them, and nothing is cached.
//!
//! No Lua runs for such a request: this handler is the last of the access phase before the Lua's (`init_worker`), and ends the
//! phase. **If it panics, the Lua does run**: the location inherits the server's `cfm.lua`, all of it, and that is what the
//! request gets. In a location without the directive the handler does nothing, also in one inside a location that has it.
//!
//! `cfm_flow panel <port> $mode;` (server and location, inherited; `off` in a location of the edge's own) is for the listeners of cPanel's ports, and
//! `cfm_flow solved <port>;` for the locations there that a solved challenge's cookie comes from: `panel.rs`.
//!
//! The counts of all workers are in shared memory, in the status as `flow`.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering::Relaxed};

use cfm_flow::panel::{WHY, Why};
use cfm_flow::seen::{self, Place};
use cfm_tables::said::{self, WAYS};
use cfm_tables::front::{self, Edge, Listed, Pass, Refuse, Verdict as Front};
use cfm_tables::{Answer, Mode, Policy, UaAction, address, always_alone, client, keys, never_alone};
use ngx::core::Status;
use ngx::ffi::{
    NGX_HTTP_CLOSE, NGX_HTTP_FORBIDDEN, NGX_HTTP_GET, NGX_HTTP_HEAD, NGX_HTTP_OPTIONS, NGX_HTTP_SRV_CONF, NGX_HTTP_TOO_MANY_REQUESTS, NGX_LOG_ERR,
    NGX_LOG_WARN, ngx_array_push, ngx_cached_time, ngx_command_t,
    ngx_conf_t, ngx_cycle_t, ngx_http_arg, ngx_http_finalize_request, ngx_http_get_indexed_variable, ngx_http_get_variable, ngx_http_get_variable_index, ngx_http_handler_pt,
    ngx_http_named_location, ngx_http_phases_NGX_HTTP_ACCESS_PHASE, ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_hash_key, ngx_list_push, ngx_pnalloc,
    ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t, ngx_table_elt_t, ngx_time, ngx_uint_t,
};
use ngx::http::{HttpModuleLocationConf, HttpModuleMainConf, NgxHttpCoreModule};
use ngx::{ngx_log_error, ngx_string};

use crate::shared::{safe, sha256, str_of};
use crate::{LocConf, Module};

/// A ban is said in the log once in so many seconds.
const LOG_SECS: u32 = 60;
const SAID: usize = 1024;
const THERE: usize = 4096;
/// Hosts of an hour whose requests the WAF looked at, and how often the daemon hears of them.
const SEEN: usize = 6144;
const SEEN_SECS: u64 = 60;
const TOLD: usize = 16_000;
const MAGIC: u64 = 0x4346_4d46_4c4f_5746; // "CFMFLOWF"
const ZONE: usize = 3 << 20;

/// How many requests a second a user agent has, all its clients together, under a rule that throttles: 20 in 2 s, as the Lua.
const UA_LIMIT: u32 = 20;
const UA_WINDOW_MS: u32 = 2000;

/// `cfm_flow front`'s variables: the mode, and what it sets, in the order of [`FRONT_VARS`].
#[derive(Clone, Copy, PartialEq)]
enum FrontConf {
    Unset,
    Off,
    On { mode: ngx_int_t, vars: Vars },
    Panel(Panel),
    /// `cfm_flow solved`: from here comes the clearance of this port of cPanel's
    Solved(Port),
}

/// A port of cPanel's. The texts live as long as the configuration.
#[derive(Clone, Copy, PartialEq)]
pub struct Port {
    /// `panel:<port>`: whom a clearance is for, and the daemon's question
    pub scope: &'static str,
    /// its variable: `cookie_cfm_clearance_p<port>`
    pub cookie: &'static str,
}

/// [`Port::scope`] and [`Port::cookie`], or why not.
///
/// # Safety
/// `cf` is the configuration being read.
unsafe fn port(cf: *mut ngx_conf_t, port: &ngx_str_t) -> Result<Port, &'static core::ffi::CStr> {
    // SAFETY: as above; the pool's own memory, written whole
    unsafe {
        let port = core::str::from_utf8(str_of(port)).ok().and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0).ok_or(c"needs a port")?;
        let kept = |t: String| -> Option<&'static str> {
            let to = ngx_pnalloc((*cf).pool, t.len()) as *mut u8;
            if to.is_null() {
                return None;
            }
            ptr::copy_nonoverlapping(t.as_ptr(), to, t.len());
            Some(core::str::from_utf8_unchecked(core::slice::from_raw_parts(to, t.len())))
        };
        match (kept(format!("panel:{port}")), kept(format!("cookie_cfm_clearance_p{port}"))) {
            (Some(scope), Some(cookie)) => Ok(Port { scope, cookie }),
            _ => Err(c"has no memory"),
        }
    }
}

/// `cfm_flow panel`: whose port it is. The texts live as long as the configuration.
#[derive(Clone, Copy, PartialEq)]
pub struct Panel {
    pub mode: ngx_int_t,
    /// `$cfm_upstream`
    pub up: ngx_int_t,
    /// as [`Port`]'s
    pub scope: &'static str,
    pub cookie: &'static str,
}
pub type Vars = [ngx_int_t; 5];
const FLOW: usize = 0;
pub const UPSTREAM: usize = 1;
pub const PASS: usize = 2;
const LUA_MS: usize = 3;
const MICRO_WHY: usize = 4;

/// A location's.
#[derive(Clone, Copy)]
pub struct Conf {
    front: FrontConf,
    /// `static`
    on: bool,
    /// where a request goes that is not a read
    writes: ngx_str_t,
    /// `$cfm_upstream`, `$cfm_cache_skip`, `$cfm_cache_gen`
    vars: [ngx_int_t; 3],
}

impl Default for Conf {
    fn default() -> Self {
        Conf { front: FrontConf::Unset, on: false, writes: ngx_str_t { len: 0, data: ptr::null_mut() }, vars: [-1; 3] }
    }
}

impl Conf {
    /// The front is inherited, but not through a location with `static`.
    pub fn merge(&mut self, prev: &Conf) {
        if self.front == FrontConf::Unset && !self.on {
            self.front = prev.front;
        }
    }
}

/// Whether a location of the configuration being read has it: lib.rs `ANY_ON`.
pub static ANY: AtomicBool = AtomicBool::new(false);
/// Whether this process' configuration does.
static ON: AtomicBool = AtomicBool::new(false);
/// Whether it has the front.
static FRONT: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct Counts {
    magic: u64,
    refused: AtomicU64,
    would_refuse: AtomicU64,
    /// they left for `@writes`
    writes: AtomicU64,
    /// a panic: the Lua had the request
    failed: AtomicU64,
    /// the front, on: to the site unchecked; on to the Lua's later steps; refused by a user agent's rule, by a fingerprint's
    passed: AtomicU64,
    went_on: AtomicU64,
    /// refused by a ban, or would be
    bans: AtomicU64,
    would_ban: AtomicU64,
    ua: AtomicU64,
    fp: AtomicU64,
    /// it was asked about something it was not told, and let the request go on; when last
    none: AtomicU64,
    none_at: AtomicU64,
    /// a panic, on or compared: the Lua had the request
    front_failed: AtomicU64,
    /// left to the Lua whole, on or compared
    left: AtomicU64,
    /// the front, compared: what the Lua said of it
    same: AtomicU64,
    differ: AtomicU64,
    /// the rest of the way, compared (`middle.rs`): the same end, another, a fact that is not the same, something `cfm.lua` never learnt
    middle: [AtomicU64; MIDDLE.len()],
    /// when there was last another end or something never learnt
    middle_at: AtomicU64,
    panel: PanelCounts,
    get: [AtomicU64; GET.len()],
    get_failed_at: AtomicU64,
    hits: [AtomicU64; HIT.len()],
    /// when last a hit was not what it would have been here, and when one could not be told
    hit_differ_at: AtomicU64,
    hit_untold_at: AtomicU64,
    /// [`BODY`]
    bodies: [AtomicU64; BODY.len()],
    body_differ_at: AtomicU64,
    scan_none_at: AtomicU64,
    gone_wrong_at: AtomicU64,
    left_for: [AtomicU64; LEFT.len()],
    /// of these, how many because something was not there, and when last
    lacked: AtomicU64,
    lacked_at: AtomicU64,
    seen_at: AtomicU64,
    /// all hosts together, of two hours; then each
    seen_all: [Place; 2],
    seen: [Place; SEEN],
    /// the cleared clients that last told the daemon that they are there
    there: [[AtomicU64; WAYS]; THERE],
    /// the bans last said in the log
    said: [[AtomicU64; WAYS]; SAID],
}

/// cPanel's ports (panel.rs).
#[repr(C)]
struct PanelCounts {
    /// compared: the same end, by what ended it; of the node's own addresses (the daemon's question, once a minute) all together
    same: [AtomicU64; WHY.len()],
    own: AtomicU64,
    /// done here, by what ended it
    did: [AtomicU64; WHY.len()],
    /// [`PANEL`], and when last
    other: [(AtomicU64, AtomicU64); PANEL.len()],
    /// the challenge's page did not come: when, in ms
    gone_at: AtomicU64,
    /// who solved a challenge
    solved: [[AtomicU64; WAYS]; SOLVED],
    /// so many of them were let in, each another browser, since a good cookie came last; and who
    row: AtomicU64,
    row_of: [AtomicU64; ROW],
}

/// Places for who solved a challenge on cPanel's ports. A node has some dozens a day.
const SOLVED: usize = 256;
/// The row is counted to here.
const ROW: usize = 8;

/// Compared: another end or another question; something the Lua never asked; not compared, for this worker lacks something, or the node's settings are new. It failed: where it
/// decides, the request went to cPanel. Done here:
/// a list, a rule or a switch was not there, and that step was left out; the daemon could not be asked, for no connection is left.
const PANEL: [&str; 7] = ["differ", "short", "skipped", "failed", "lacked", "unasked", "let_in"];
pub const PANEL_DIFFER: usize = 0;
pub const PANEL_SHORT: usize = 1;
pub const PANEL_SKIPPED: usize = 2;
pub const PANEL_FAILED: usize = 3;
pub const PANEL_LACKED: usize = 4;
pub const PANEL_UNASKED: usize = 5;
/// whoever decides: it solved the challenge, came back without a good cookie, and was let in
pub const PANEL_LET_IN: usize = 6;

pub fn panel(what: usize) {
    if let Some(n) = counts() {
        n.panel.other[what].0.fetch_add(1, Relaxed);
        n.panel.other[what].1.store(now() as u64, Relaxed);
    }
}

/// What became of a request there. `own`: it is the node's.
pub fn panel_end(why: Why, compared: bool, own: bool) {
    if let Some(n) = counts() {
        let to = match (compared, own) {
            (true, true) => &n.panel.own,
            (true, false) => &n.panel.same[why as usize],
            (false, _) => &n.panel.did[why as usize],
        };
        to.fetch_add(1, Relaxed);
        if why == Why::Cleared && n.panel.row.load(Relaxed) != 0 {
            n.panel.row.store(0, Relaxed);
        }
    }
}

/// `who` was let in without a good cookie. The same browser counts once in a row, however often it comes.
pub fn panel_row(who: &str) {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let Some(n) = counts() else { return };
    let mut h = DefaultHasher::new();
    who.hash(&mut h);
    let (h, len) = (h.finish(), (n.panel.row.load(Relaxed) as usize).min(ROW));
    if len < ROW && !n.panel.row_of[..len].iter().any(|w| w.load(Relaxed) == h) {
        n.panel.row_of[len].store(h, Relaxed);
        n.panel.row.store(len as u64 + 1, Relaxed);
    }
}

pub fn panel_page_gone() {
    if let Some(n) = counts() {
        n.panel.gone_at.store(wall_ms(), Relaxed);
    }
}

/// These `secs`?
pub fn panel_page_is_gone(secs: u64) -> bool {
    counts().is_some_and(|n| wall_ms().saturating_sub(n.panel.gone_at.load(Relaxed)) < secs * 1000)
}

/// As the Lua's `ngx.now()`, whose mark for the same is over to the ms.
fn wall_ms() -> u64 {
    // SAFETY: nginx's cached time, written by this thread
    let t = unsafe { &*ngx_cached_time };
    t.sec as u64 * 1000 + t.msec as u64
}

/// `who` has solved a challenge just now.
pub fn panel_solved(who: &str) {
    if let Some(n) = counts() {
        said::remember(&n.panel.solved, who, now() as u64);
    }
}

/// Did it, these `secs`?
pub fn panel_has_solved(who: &str, secs: u32) -> bool {
    counts().is_some_and(|n| said::remembers(&n.panel.solved, who, now() as u64, secs))
}

fn panel_status(n: &PanelCounts, o: &mut String) {
    use core::fmt::Write;
    let all = |o: &mut String, name: &str, of: &[AtomicU64]| {
        let _ = write!(o, r#""{name}":{{"#);
        for (i, (why, a)) in WHY.iter().zip(of).filter(|(_, a)| a.load(Relaxed) > 0).enumerate() {
            let _ = write!(o, r#"{}"{why}":{}"#, if i == 0 { "" } else { "," }, a.load(Relaxed));
        }
        o.push_str("},");
    };
    o.push_str(r#","panel":{"#);
    all(o, "same", &n.same);
    all(o, "did", &n.did);
    let _ = write!(o, r#""own":{},"page_gone_at":{},"row":{}"#, n.own.load(Relaxed), n.gone_at.load(Relaxed) / 1000, n.row.load(Relaxed));
    for (name, (a, at)) in PANEL.iter().zip(&n.other) {
        let _ = write!(o, r#","{name}":{},"{name}_at":{}"#, a.load(Relaxed), at.load(Relaxed));
    }
    o.push('}');
}

const MIDDLE: [&str; 4] = ["middle_same", "middle_differ", "middle_fact", "middle_short"];

/// What the comparison of the middle came to; None: words that this does not know.
pub fn held(what: &Option<cfm_flow::middle::Held>) {
    use cfm_flow::middle::Held;
    let i = match what {
        Some(Held::Same) => 0,
        Some(Held::End(..)) => 1,
        Some(Held::Fact(_)) | None => 2,
        Some(Held::Short(_)) => 3,
        Some(Held::Cut) => return,
    };
    if let Some(n) = counts() {
        n.middle[i].fetch_add(1, Relaxed);
        if matches!(i, 1 | 3) {
            n.middle_at.store(now() as u64, Relaxed);
        }
    }
}

/// The whole way (`get.rs`): to the site, to the challenge, refused; failed.
const GET: [&str; 6] = ["get_site", "get_challenge", "get_refused", "get_failed", "get_page", "get_failed_refused"];
pub const GET_SITE: usize = 0;
pub const GET_CHALLENGE: usize = 1;
pub const GET_REFUSED: usize = 2;
pub const GET_FAILED: usize = 3;
/// of those to the site, how many asked the page cache
pub const GET_PAGE: usize = 4;
/// of those that failed, how many were to be refused already, and were
pub const GET_FAILED_REFUSED: usize = 5;

pub fn get(what: usize) {
    if let Some(n) = counts() {
        n.get[what].fetch_add(1, Relaxed);
        if what == GET_FAILED {
            n.get_failed_at.store(now() as u64, Relaxed);
        }
    }
}

/// Hits of the WAF (hit.rs): done here; the daemon to be told of it, or not, for it had heard of this client lately; what of that did not get there (nobody took it, or no answer
/// to a challenge's mark); those of `cfm.lua`,
/// compared.
const HIT: [&str; 6] = ["hit_done", "hit_told", "hit_quiet", "hit_untold", "hit_same", "hit_differ"];
pub const HIT_DONE: usize = 0;
pub const HIT_TOLD: usize = 1;
pub const HIT_QUIET: usize = 2;
pub const HIT_UNTOLD: usize = 3;
pub const HIT_SAME: usize = 4;
pub const HIT_DIFFER: usize = 5;

pub fn hit(what: usize) {
    if let Some(n) = counts() {
        n.hits[what].fetch_add(1, Relaxed);
        match what {
            HIT_DIFFER => n.hit_differ_at.store(now() as u64, Relaxed),
            HIT_UNTOLD => n.hit_untold_at.store(now() as u64, Relaxed),
            _ => (),
        }
    }
}

/// Of requests with a body (step 5.6): those that cfm-edge read one of; POSTs that it kept for after the challenge, and that came back; held against what `cfm.lua`
/// asked and handed over; and uploads whose visitor waited for ClamAV: all, refused, and those that passed without an answer.
/// Then what went wrong: a challenged form that could not be kept, and is lost; one that came back and passed without all that the WAF says of it; and a request that passed
/// without the daemon's word, for it could not be asked.
const BODY: [&str; 11] = ["body_read", "body_kept", "body_back", "body_same", "body_differ", "scan_asked", "scan_found", "scan_none", "body_lost", "back_unread", "unasked"];
pub const BODY_READ: usize = 0;
pub const BODY_KEPT: usize = 1;
pub const BODY_BACK: usize = 2;
pub const BODY_SAME: usize = 3;
pub const BODY_DIFFER: usize = 4;
pub const SCAN_ASKED: usize = 5;
pub const SCAN_FOUND: usize = 6;
pub const SCAN_NONE: usize = 7;
pub const BODY_LOST: usize = 8;
pub const BACK_UNREAD: usize = 9;
pub const UNASKED: usize = 10;

pub fn body(what: usize) {
    if let Some(n) = counts() {
        n.bodies[what].fetch_add(1, Relaxed);
        match what {
            BODY_DIFFER => n.body_differ_at.store(now() as u64, Relaxed),
            SCAN_NONE => n.scan_none_at.store(now() as u64, Relaxed),
            BODY_LOST | BACK_UNREAD | UNASKED => n.gone_wrong_at.store(now() as u64, Relaxed),
            _ => (),
        }
    }
}

/// A panic before anything was decided: `cfm.lua` has the request.
pub fn front_failed() {
    if let Some(n) = counts() {
        n.front_failed.fetch_add(1, Relaxed);
    }
}

/// The WAF looked at a request of this host, whoever asked it to. False: nothing counts here.
pub fn seen(host: &[u8]) -> bool {
    let Some(n) = counts() else { return false };
    let now = now() as u64;
    seen::count(&n.seen, host, now / 3600);
    if !host.is_empty() {
        // all of them together
        seen::count(&n.seen_all, b"", now / 3600);
    }
    let last = n.seen_at.load(Relaxed);
    if now.saturating_sub(last) >= SEEN_SECS && n.seen_at.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
        for b in [&n.seen_all[..], &n.seen].into_iter().flat_map(|all| seen::bodies(all, now / 3600, TOLD)) {
            crate::ask::tell(b"/nginx/waf/stats", b.as_bytes());
        }
    }
    true
}

/// For `cfm.lua`, which asks the WAF about the requests that are its own: 1, counted; 0, nothing counts here.
///
/// # Safety
/// `host` is null or readable for `len` bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_seen_v1(host: *const u8, len: usize) -> c_int {
    let host: &[u8] = if host.is_null() {
        &[]
    } else {
        // SAFETY: as above
        unsafe { core::slice::from_raw_parts(host, len) }
    };
    catch_unwind(|| seen(host)).unwrap_or(false).into()
}

/// Why a request that could have been cfm-edge's to its end is `cfm.lua`'s, in the order of [`LEFT`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Left {
    /// no GET or HEAD, or one with a body
    Body,
    /// a form that comes back from a challenge
    Form,
    /// its site has pages in the Site Cache, and the configuration not what their way here takes
    Pages,
    /// a host of cPanel's own services
    Panel,
    /// a WAF test address
    Test,
    /// its clearance was taken back
    Revoked,
    /// cleared, and there may be a deny that is not known here
    Deny,
    /// the WAF has a hit, and the mode is not `all`; or there is something about it that only the Lua counts, or the Lua has not said what the node sets
    Hit,
    /// not there: the node's switches, the edge's lists, the daemon's token, what the node sets for its WAF, what is excluded from it, its verdict
    Switches,
    Lists,
    Token,
    WafSettings,
    Excludes,
    Verdict,
    NoMemory,
    /// more header lines than the WAF reads: said in the log, or refused
    Headers,
    /// `FP_POLICY = 0`
    Policies,
    /// no connection is left for a question
    Busy,
    /// a form that could not be kept here, should it meet a challenge
    NoPlace,
}
const LEFT: [&str; 19] =
    ["body", "form", "pages", "panel", "test", "revoked", "deny", "hit", "switches", "lists", "token", "waf_settings", "excludes", "verdict", "no_memory", "headers", "policies", "busy", "no_place"];

pub fn left(why: Left) {
    if let Some(n) = counts() {
        n.left_for[why as usize].fetch_add(1, Relaxed);
        use Left::*;
        if matches!(why, Switches | Lists | Token | WafSettings | Excludes | Verdict | NoMemory | Busy) {
            n.lacked.fetch_add(1, Relaxed);
            n.lacked_at.store(now() as u64, Relaxed);
        }
    }
}

/// Has this client told the daemon that it is there, in the last `secs`? If not, it has now.
pub fn first_in(who: &str, now: u64, secs: u32) -> bool {
    counts().is_some_and(|n| said::say(&n.there, who, now, secs))
}

static COUNTS: AtomicPtr<Counts> = AtomicPtr::new(ptr::null_mut());

fn counts() -> Option<&'static Counts> {
    // SAFETY: the zone outlives the worker's cycle, and only its atomics change
    unsafe { COUNTS.load(Relaxed).as_ref() }
}

/// `cfm_flow static @writes;`, `cfm_flow front $mode;`, `cfm_flow panel <port> $mode;`, `cfm_flow solved <port>;`, `cfm_flow off;`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's location conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    const TAKES: &core::ffi::CStr = c"takes \"static\" and a named location, \"front\" and a variable, \"panel\" with a port and a variable, \"solved\" and a port, or \"off\"";
    let no = |why: &'static core::ffi::CStr| why.as_ptr() as *mut c_char;
    // SAFETY: as above; NGX_CONF_TAKE123: one to three arguments
    unsafe {
        let c = &mut (*(conf as *mut LocConf)).flow;
        if c.on || c.front != FrontConf::Unset {
            return no(c"is duplicate");
        }
        let args = core::slice::from_raw_parts((*(*cf).args).elts as *const ngx_str_t, (*(*cf).args).nelts);
        let index = |name: &'static str| ngx_http_get_variable_index(cf, &mut ngx_str_t { len: name.len(), data: name.as_ptr() as *mut u8 });
        let of = |v: &ngx_str_t| ngx_http_get_variable_index(cf, &mut ngx_str_t { len: v.len - 1, data: v.data.add(1) });
        let front = match (str_of(&args[1]), args.get(2)) {
            (b"panel", Some(port)) if args.len() == 4 && args[3].len > 1 && str_of(&args[3]).starts_with(b"$") => {
                let Port { scope, cookie } = match self::port(cf, port) {
                    Ok(p) => p,
                    Err(why) => return no(why),
                };
                let p = Panel { mode: of(&args[3]), up: index("cfm_upstream"), scope, cookie };
                if p.mode < 0 || p.up < 0 {
                    return no(c"no room for its variables");
                }
                c.front = FrontConf::Panel(p);
                crate::panel::ANY.store(true, Relaxed);
                true
            }
            _ if args.len() > 3 => return no(TAKES),
            (b"solved", Some(port)) => {
                c.front = match self::port(cf, port) {
                    Ok(p) => FrontConf::Solved(p),
                    Err(why) => return no(why),
                };
                crate::panel::SOLVED.store(true, Relaxed);
                crate::panel::ANY.store(true, Relaxed);
                true
            }
            (b"off", None) => {
                c.front = FrontConf::Off;
                return ptr::null_mut();
            }
            // (one that the configuration does not have fails it)
            (b"static", Some(w)) if w.len > 1 && str_of(w).starts_with(b"@") && (*cf).cmd_type as u32 & NGX_HTTP_SRV_CONF == 0 => {
                c.vars = ["cfm_upstream", "cfm_cache_skip", "cfm_cache_gen"].map(index);
                if c.vars.iter().any(|i| *i < 0) {
                    return no(c"no room for its variables");
                }
                (c.on, c.writes) = (true, *w);
                false
            }
            (b"front", Some(v)) if v.len > 1 && str_of(v).starts_with(b"$") => {
                let mode = ngx_http_get_variable_index(cf, &mut ngx_str_t { len: v.len - 1, data: v.data.add(1) });
                let vars = ["cfm_flow", "cfm_upstream", "cfm_pass", "cfm_lua_ms", "cfm_micro_why"].map(index);
                if mode < 0 || vars.iter().any(|i| *i < 0) {
                    return no(c"no room for its variables");
                }
                c.front = FrontConf::On { mode, vars };
                true
            }
            _ => return no(TAKES),
        };
        let zone = ngx_shared_memory_add(cf, &mut ngx_string!("cfm_flow"), ZONE, &raw mut crate::ngx_http_cfm_module as *mut c_void);
        if zone.is_null() {
            return no(c"has no memory");
        }
        (*zone).init = Some(init_zone);
        let Some(main) = Module::main_conf_mut(&*cf) else { return no(c"has no http block") };
        main.flow = zone;
        if front {
            main.flow_front = true;
        } else {
            main.flow_static = true;
        }
        ANY.store(true, Relaxed);
    }
    ptr::null_mut()
}

/// In the master; `data` is the counts when a reload keeps the zone. It never fails: without them nothing is counted, and a
/// ban is said at each request.
unsafe extern "C" fn init_zone(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        let mut c = data as *mut Counts;
        if c.is_null() || (*c).magic != MAGIC {
            c = ngx_slab_calloc((*zone).shm.addr as *mut ngx_slab_pool_t, size_of::<Counts>()) as *mut Counts;
            if !c.is_null() {
                (*c).magic = MAGIC;
            }
        }
        (*zone).data = c as *mut c_void;
    }
    Status::NGX_OK.into()
}

/// The handler, where the configuration has the directive. False: no memory.
///
/// # Safety
/// `cf` is the http block being finished.
pub unsafe fn install(cf: *mut ngx_conf_t) -> bool {
    // SAFETY: as above
    unsafe {
        let Some(core) = NgxHttpCoreModule::main_conf_mut(&*cf) else { return false };
        let h = ngx_array_push(&mut core.phases[ngx_http_phases_NGX_HTTP_ACCESS_PHASE as usize].handlers) as *mut ngx_http_handler_pt;
        if h.is_null() {
            return false;
        }
        *h = Some(access);
    }
    true
}

fn ours(h: ngx_http_handler_pt) -> bool {
    let f: unsafe extern "C" fn(*mut ngx_http_request_t) -> ngx_int_t = access;
    h.is_some_and(|h| ptr::fn_addr_eq(h, f))
}

/// In a new worker: the counts, and the handler's place. It ends the phase, so it has to come after every other access
/// handler (`deny`, `auth_request`), and before the Lua's, which puts itself last at its first request, as this one does here.
///
/// # Safety
/// The worker's own cycle, before it has a request; `zone` is null or that cycle's.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, zone: *mut ngx_shm_zone_t, (on, front): (bool, bool)) {
    ON.store(on, Relaxed);
    FRONT.store(front, Relaxed);
    // SAFETY: as above. The engine's handlers end with an empty checker, all there is of the last entry
    unsafe {
        COUNTS.store(if zone.is_null() { ptr::null_mut() } else { (*zone).data as *mut Counts }, Relaxed);
        let Some(core) = NgxHttpCoreModule::main_conf(&*cycle).filter(|_| on || front) else { return };
        let all = core.phase_engine.handlers;
        let mut i = 0;
        while !all.is_null() && (*all.add(i)).checker.is_some() {
            if ours((*all.add(i)).handler) {
                // `next` is behind the phase's end, which has an entry of its own
                let last = (*all.add(i)).next - 2;
                core::slice::from_raw_parts_mut(all.add(i), last + 1 - i).rotate_left(1);
                return;
            }
            i += 1;
        }
    }
}

/// The part of the module's status.
pub fn status(o: &mut String) {
    use core::fmt::Write;
    let _ = write!(o, r#"{{"static":{}"#, ON.load(Relaxed));
    if let Some(c) = counts() {
        let n = |a: &AtomicU64| a.load(Relaxed);
        let _ = write!(
            o,
            r#","refused":{},"would_refuse":{},"writes":{},"failed":{}"#,
            n(&c.refused),
            n(&c.would_refuse),
            n(&c.writes),
            n(&c.failed)
        );
        if FRONT.load(Relaxed) {
            let all = [
                ("passed", &c.passed), ("went_on", &c.went_on), ("bans", &c.bans), ("would_ban", &c.would_ban), ("ua", &c.ua), ("fp", &c.fp),
                ("none", &c.none), ("none_at", &c.none_at), ("front_failed", &c.front_failed), ("left", &c.left), ("same", &c.same),
                ("differ", &c.differ),
            ];
            o.push_str(r#","front":true"#);
            for (name, a) in all {
                let _ = write!(o, r#","{name}":{}"#, n(a));
            }
            if crate::panel::ANY.load(Relaxed) {
                panel_status(&c.panel, o);
            }
            if crate::middle::on() {
                for (name, a) in GET.iter().zip(&c.get) {
                    let _ = write!(o, r#","{name}":{}"#, n(a));
                }
                for (name, a) in HIT.iter().zip(&c.hits) {
                    let _ = write!(o, r#","{name}":{}"#, n(a));
                }
                for (name, a) in BODY.iter().zip(&c.bodies) {
                    let _ = write!(o, r#","{name}":{}"#, n(a));
                }
                let _ = write!(o, r#","body_differ_at":{},"scan_none_at":{},"gone_wrong_at":{}"#, n(&c.body_differ_at), n(&c.scan_none_at), n(&c.gone_wrong_at));
                let lost = crate::waf_rate::PUSHED.lost().unwrap_or(0);
                let _ = write!(o, r#","hit_differ_at":{},"hit_untold_at":{},"hit_lost":{lost}"#, n(&c.hit_differ_at), n(&c.hit_untold_at));
                for (name, a) in LEFT.iter().zip(&c.left_for) {
                    let _ = write!(o, r#","left_{name}":{}"#, n(a));
                }
                let _ = write!(o, r#","get_failed_at":{},"lacked":{},"lacked_at":{}"#, n(&c.get_failed_at), n(&c.lacked), n(&c.lacked_at));
                let _ = write!(o, r#","middle":true,"middle_at":{}"#, n(&c.middle_at));
                for (name, a) in MIDDLE.iter().zip(&c.middle) {
                    let _ = write!(o, r#","{name}":{}"#, n(a));
                }
            }
        }
    }
    o.push('}');
}

/// The port of cPanel's whose listener this request came to.
///
/// # Safety
/// `r` is live, or over with its pool still there.
pub unsafe fn panel_of(r: *mut ngx_http_request_t) -> Option<Panel> {
    // SAFETY: as above
    match unsafe { Module::location_conf(&*r) }.map(|c| c.flow) {
        Some(Conf { on: false, front: FrontConf::Panel(p), .. }) => Some(p),
        _ => None,
    }
}

/// The port of cPanel's whose clearance comes from this request's location.
///
/// # Safety
/// As [`panel_of`]'s.
pub unsafe fn solved_of(r: *mut ngx_http_request_t) -> Option<Port> {
    // SAFETY: as above
    match unsafe { Module::location_conf(&*r) }.map(|c| c.flow) {
        Some(Conf { on: false, front: FrontConf::Solved(p), .. }) => Some(p),
        _ => None,
    }
}

enum Verdict {
    Refuse,
    Writes,
    /// the policy's version, where the file may come from the cache
    Serve(Option<u64>),
}

unsafe extern "C" fn access(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls it with a live request in its access phase
    unsafe {
        let Some(c) = Module::location_conf(&*r).map(|c| c.flow) else { return Status::NGX_DECLINED.into() };
        if let (false, FrontConf::Panel(p)) = (c.on, c.front) {
            return crate::panel::way(r, &p);
        }
        if let Some(rc) = crate::get::again(r) {
            return rc;
        }
        if let (false, FrontConf::On { mode, vars }) = (c.on, c.front) {
            return first_steps(r, mode, &vars);
        }
        if !c.on {
            return Status::NGX_DECLINED.into();
        }
        let Ok(what) = catch_unwind(AssertUnwindSafe(|| static_file(r))) else {
            if let Some(n) = counts() {
                n.failed.fetch_add(1, Relaxed);
            }
            ngx_log_error!(NGX_LOG_ERR, (*(*r).connection).log, "ngx_cfm: cfm_flow failed on a request, which goes to cfm.lua");
            return Status::NGX_DECLINED.into();
        };
        match what {
            Verdict::Refuse => {
                set(r, c.vars[0], b"cfm_block");
                refuse(r, NGX_HTTP_FORBIDDEN, &[("X-CFM-Action", "x-cfm-action", b"block"), ("X-CFM-Edge-Ban", "x-cfm-edge-ban", b"1")])
            }
            Verdict::Writes => {
                let mut to = c.writes;
                named(r, &mut to)
            }
            Verdict::Serve(version) => {
                if let Some(v) = version {
                    if let Some(v) = keep(r, &[v.to_string().as_bytes()]) {
                        set(r, c.vars[2], v);
                        set(r, c.vars[1], b"0");
                    }
                }
                end_phase(r)
            }
        }
    }
}

/// The access phase is over: past the Lua's handler, which is behind this one (nginx adds one).
///
/// # Safety
/// `r` is live, in this module's access handler.
pub unsafe fn end_phase(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        let Some(core) = NgxHttpCoreModule::main_conf(&*r) else { return Status::NGX_DECLINED.into() };
        let here = &*core.phase_engine.handlers.add((*r).phase_handler as usize);
        (*r).phase_handler = here.next as ngx_int_t - 1;
    }
    Status::NGX_OK.into()
}

/// The request goes on in this named location, as by the Lua's `ngx.exec`.
///
/// # Safety
/// As [`end_phase`]'s. The request may be gone after this: the handler does nothing more with it.
pub unsafe fn go_on_in(r: *mut ngx_http_request_t, to: &'static str) -> ngx_int_t {
    // SAFETY: as above; nginx only reads the name
    unsafe { named(r, &mut ngx_str_t { len: to.len(), data: to.as_ptr() as *mut u8 }) }
}

/// # Safety
/// As [`go_on_in`]'s.
unsafe fn named(r: *mut ngx_http_request_t, to: &mut ngx_str_t) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        ngx_http_named_location(r, to);
        // (its own count of the request, which may be gone after this)
        ngx_http_finalize_request(r, Status::NGX_DONE.into());
    }
    Status::NGX_DONE.into()
}

/// A refusal of this client only: no cache in between may keep it for others.
///
/// # Safety
/// As [`end_phase`]'s.
pub unsafe fn refuse(r: *mut ngx_http_request_t, status: u32, headers: &[(&'static str, &'static str, &[u8])]) -> ngx_int_t {
    // SAFETY: as above
    unsafe {
        (*r).headers_out.cache_control = header(r, "Cache-Control", b"private, no-store", "cache-control");
        for (name, lower, value) in headers {
            header(r, name, value, lower);
        }
    }
    status as ngx_int_t
}

/// `cfm_flow front`: what [`front::front`] says, and its doing.
///
/// # Safety
/// As [`end_phase`]'s; the indexes are the configuration's.
unsafe fn first_steps(r: *mut ngx_http_request_t, mode: ngx_int_t, vars: &Vars) -> ngx_int_t {
    let declined: ngx_int_t = Status::NGX_DECLINED.into();
    // SAFETY: as above; what is set is static, or in the request's pool
    unsafe {
        // (this may be its second way through: a location's named one)
        set(r, vars[FLOW], b"");
        let compare = match text(ngx_http_get_indexed_variable(r, mode as ngx_uint_t)) {
            b"on" => false,
            b"compare" => true,
            _ => return declined,
        };
        let mut live = Live { r, compare, retry: 0, ua: Vec::new(), id: 0 };
        let Ok(what) = catch_unwind(AssertUnwindSafe(|| {
            let mut nc = ngx_str_t { len: 0, data: ptr::null_mut() };
            // the challenge page's way past a CDN: the Lua takes it out of the query before anything else
            if ngx_http_arg(r, c"cfm_nc".as_ptr() as *mut u8, 6, &mut nc) == Status::NGX_OK.into() {
                return Front::Leave;
            }
            front::front(&mut live)
        })) else {
            if let Some(n) = counts() {
                n.front_failed.fetch_add(1, Relaxed);
            }
            ngx_log_error!(NGX_LOG_ERR, (*(*r).connection).log, "ngx_cfm: cfm_flow failed on a request, which goes to cfm.lua");
            return declined;
        };
        if let Some(n) = counts() {
            let of = match what {
                Front::Leave => Some(&n.left),
                _ if compare => None,
                Front::Pass(_) => Some(&n.passed),
                Front::On { .. } => Some(&n.went_on),
                Front::Refuse(Refuse::Ua | Refuse::Throttled) => Some(&n.ua),
                Front::Refuse(Refuse::Fingerprint) => Some(&n.fp),
                Front::Refuse(Refuse::Banned) => None, // counted with its line
            };
            if let Some(of) = of {
                of.fetch_add(1, Relaxed);
            }
        }
        if what == Front::Leave {
            return declined;
        }
        if compare {
            if let Some(word) = keep(r, &[b"=", what.word().as_bytes()]) {
                set(r, vars[FLOW], word);
            }
            return declined;
        }
        let log = (*(*r).connection).log;
        let ip = || safe(str_of(&(*(*r).connection).addr_text));
        match what {
            Front::Leave => declined,
            Front::On { held, .. } => {
                set(r, vars[FLOW], what.word().as_bytes());
                let whole = crate::middle::whole(r);
                if !held && whole != crate::middle::Whole::No {
                    if let Some(rc) = crate::get::begin(r, vars, what.word().contains("challenge"), whole) {
                        return rc;
                    }
                }
                crate::middle::begin(r, what.word().contains("challenge"));
                declined
            }
            Front::Pass(by) => {
                if !to_site(r, vars) {
                    return declined;
                }
                let (said, why): (&[u8], &[u8]) = match by {
                    Pass::Alone => (b"self_ip", b"self-ip"),
                    Pass::WellKnown => (b"well-known", b""),
                    Pass::Cdn => (b"", b"cdn"),
                    Pass::Own | Pass::Crawler => (b"", b""),
                };
                if !said.is_empty() {
                    header(r, "X-CFM-Bypass", said, "x-cfm-bypass");
                }
                // why its page did not come from the cache, for the log, where it could have
                if !why.is_empty() && crate::cache::pages(str_of(&(*r).headers_in.server)) {
                    set(r, vars[MICRO_WHY], why);
                }
                end_phase(r)
            }
            Front::Refuse(Refuse::Banned) => {
                set(r, vars[UPSTREAM], b"cfm_block");
                refuse(r, NGX_HTTP_FORBIDDEN, &[("X-CFM-Action", "x-cfm-action", b"block"), ("X-CFM-Edge-Ban", "x-cfm-edge-ban", b"1")])
            }
            Front::Refuse(Refuse::Ua) => {
                ngx_log_error!(NGX_LOG_WARN, log, "[cfm] ua_emerg=block ua={} ip={} host={}", safe(&live.ua), ip(), safe(var(r, "host")));
                NGX_HTTP_CLOSE as ngx_int_t
            }
            Front::Refuse(Refuse::Throttled) => {
                ngx_log_error!(NGX_LOG_WARN, log, "[cfm] ua_emerg=throttle ua={} retry={} ip={}", safe(&live.ua), live.retry, ip());
                let retry = live.retry.to_string();
                refuse(r, NGX_HTTP_TOO_MANY_REQUESTS, &[("X-CFM-UA-Emergency", "x-cfm-ua-emergency", b"throttle"), ("Retry-After", "retry-after", retry.as_bytes())])
            }
            Front::Refuse(Refuse::Fingerprint) => {
                ngx_log_error!(NGX_LOG_WARN, log, "[cfm] fp_deny ip={} host={} fpid={:08x}", ip(), safe(var(r, "host")), live.id);
                set(r, vars[UPSTREAM], b"cfm_block");
                refuse(r, NGX_HTTP_FORBIDDEN, &[("X-CFM-Action", "x-cfm-action", b"fp_deny")])
            }
        }
    }
}

/// To the site, and how long that took. False: no memory, and nothing is set.
///
/// # Safety
/// `r` is live; the indexes are the configuration's.
pub unsafe fn to_site(r: *mut ngx_http_request_t, vars: &Vars) -> bool {
    // SAFETY: as above; what is set is static, or in the request's pool
    unsafe {
        let Some(to) = origin(r) else { return false };
        let now = &*ngx_cached_time;
        let ms = (now.sec as i64 - (*r).start_sec as i64) * 1000 + now.msec as i64 - (*r).start_msec as i64;
        let Some(ms) = keep(r, &[format!("{}.0", ms.max(0)).as_bytes()]) else { return false };
        set(r, vars[LUA_MS], ms);
        set(r, vars[UPSTREAM], b"cfm_apache");
        set(r, vars[PASS], to);
        true
    }
}

/// Where a request that passes goes (`$cfm_pass`), as `cfm.lua`'s `origin_pass_for`: the configuration's own upstreams, but for a
/// WebSocket's connection, which nothing may share. None: no memory.
///
/// # Safety
/// `r` is live.
unsafe fn origin<'a>(r: *mut ngx_http_request_t) -> Option<&'a [u8]> {
    // SAFETY: as above
    unsafe {
        let tls = var(r, "scheme") == b"https";
        if var(r, "cfm_origin_conf") == b"1" && var(r, "cfm_ws_upgrade") != b"websocket" {
            return Some(if tls { b"https://cfm_origin_https" } else { b"http://cfm_origin_http" });
        }
        let to = match var(r, "server_addr") {
            b"" => b"127.0.0.1",
            a => a,
        };
        let (open, close): (&[u8], &[u8]) = if to.contains(&b':') { (b"[", b"]") } else { (b"", b"") };
        let (scheme, port): (&[u8], &[u8]) = if tls { (b"https://", b":443") } else { (b"http://", b":80") };
        keep(r, &[scheme, open, to, close, port])
    }
}

/// A request, answering [`front::front`].
struct Live {
    r: *mut ngx_http_request_t,
    /// nothing is counted or logged: the Lua does the same after this
    compare: bool,
    retry: c_int,
    /// the user agent in the form its rule has, and the fingerprint's id, for the log
    ua: Vec<u8>,
    id: u32,
}

impl Live {
    fn var(&self, name: &'static str) -> &[u8] {
        // SAFETY: the live request this was made for, in its worker's thread
        unsafe { var(self.r, name) }
    }

    /// Nothing is known of what was asked: counted, and it is a no.
    fn none(&self) -> bool {
        if let Some(n) = counts().filter(|_| !self.compare) {
            n.none.fetch_add(1, Relaxed);
            n.none_at.store(now() as u64, Relaxed);
        }
        false
    }

    fn addr(&self) -> &[u8] {
        // SAFETY: as above
        unsafe { str_of(&(*(*self.r).connection).addr_text) }
    }
}

/// Who asks about a ban, and so what counts it. One that is only compared is neither counted nor logged.
#[derive(Clone, Copy, PartialEq)]
enum By {
    Static,
    Front,
    Compared,
}

fn now() -> i64 {
    // (nginx's cached time)
    ngx_time() as i64
}

impl Edge for Live {
    fn listed(&mut self) -> Listed {
        match self.var("cfm_bypass_ip") {
            b"1" => Listed::Crawler,
            b"2" => Listed::Cdn,
            _ => Listed::No,
        }
    }

    fn locked_down(&mut self) -> bool {
        let host = cfm_cache::normal_host(self.var("host"));
        crate::tables::tables().is_some_and(|t| matches!(t.locked_down(&host, now()), Answer::Yes { mode: Mode::Enforce, .. }))
    }

    fn pages(&mut self) -> bool {
        // SAFETY: as in `var`
        crate::cache::pages(unsafe { str_of(&(*self.r).headers_in.server) })
    }

    fn banned(&mut self) -> bool {
        // SAFETY: as in `var`
        match unsafe { banned(self.r, if self.compare { By::Compared } else { By::Front }) } {
            Some(yes) => yes,
            None => self.none(),
        }
    }

    fn alone(&mut self) -> bool {
        let Some(ip) = address(self.addr()) else { return false };
        always_alone(ip) || !never_alone(ip) && crate::tables::tables().and_then(|t| t.alone(ip)) == Some(true)
    }

    fn own(&mut self) -> bool {
        let to = self.var("server_addr");
        let from = if self.var("http_cf_connecting_ip").is_empty() { self.var("realip_remote_addr") } else { self.addr() };
        !to.is_empty() && from == to
    }

    fn well_known(&mut self) -> bool {
        // SAFETY: as in `var`: the request's own strings
        let (method, path, args, target) =
            unsafe { (str_of(&(*self.r).method_name), str_of(&(*self.r).uri), str_of(&(*self.r).args), str_of(&(*self.r).unparsed_uri)) };
        front::well_known(method, path, args, target)
            && !self.var("http_upgrade").windows(9).any(|w| w.eq_ignore_ascii_case(b"websocket"))
    }

    fn ua(&mut self) -> Option<UaAction> {
        let any = crate::tables::tables().and_then(|t| t.any_ua());
        if any.is_none() {
            self.none();
        }
        let t = crate::tables::tables().filter(|_| any == Some(true))?;
        // SAFETY: as in `var`; a request without the header has no rule
        let v = unsafe { find(self.r, "http_user_agent") };
        if v.is_null() || unsafe { (*v).not_found() } != 0 {
            return None;
        }
        self.ua = keys::user_agent(self.var("http_user_agent"));
        t.ua_rule(&self.ua, now()).flatten()
    }

    fn throttled(&mut self) -> bool {
        if self.compare {
            return true; // the Lua says so where the rule is, and counts after that
        }
        if self.ua == b"-" {
            return false; // none at all: no one to count
        }
        let what = [b"ua_emerg|", &self.ua[..]].concat();
        // SAFETY: the bytes of `what`, in the worker's own thread
        self.retry = unsafe { crate::waf_rate::cfm_throttle_v1(what.as_ptr(), what.len(), ptr::null(), 0, UA_LIMIT, UA_WINDOW_MS) };
        if self.retry < 0 {
            return self.none();
        }
        self.retry > 0
    }

    fn policy(&mut self) -> Option<Policy> {
        // SAFETY: as in `var`
        let (id, policy) = unsafe { policy(self.r) }?;
        self.id = id;
        policy
    }
}

/// The client's fingerprint, and the policy armed for it. None: no policy is armed at all, or it has no fingerprint.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn policy(r: *mut ngx_http_request_t) -> Option<(u32, Option<Policy>)> {
    let t = crate::tables::tables().filter(|t| t.any_policy())?;
    // SAFETY: as above
    unsafe {
        // through a trusted proxy the handshake is the proxy's
        if var(r, "realip_remote_addr") != str_of(&(*(*r).connection).addr_text) {
            return None;
        }
        let id = keys::fingerprint(var(r, "cfm_tls_tuple"), sha256)?;
        Some((id, t.policy(id, now()).flatten()))
    }
}

/// `int cfm_flow_compared_v1(int same);`: the Lua's word on a request whose `$cfm_flow` began with `=`.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_flow_compared_v1(same: c_int) {
    if let Some(n) = counts() {
        (if same != 0 { &n.same } else { &n.differ }).fetch_add(1, Relaxed);
    }
}

/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn static_file(r: *mut ngx_http_request_t) -> Verdict {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        if banned(r, By::Static) == Some(true) {
            return Verdict::Refuse;
        }
        let mut rt = ngx_str_t { len: 0, data: ptr::null_mut() };
        let replay = ngx_http_arg(r, c"cfm_rt".as_ptr() as *mut u8, 6, &mut rt) == Status::NGX_OK.into() && rt.len > 0;
        if replay || !matches!((*r).method as u32, NGX_HTTP_GET | NGX_HTTP_HEAD | NGX_HTTP_OPTIONS) {
            if let Some(n) = counts() {
                n.writes.fetch_add(1, Relaxed);
            }
            return Verdict::Writes;
        }
        Verdict::Serve(crate::cache::asset_version(str_of(&(*r).headers_in.server), str_of(&(*r).uri)))
    }
}

/// Is this a banned client behind a trusted proxy, and to be refused? None: the daemon's list is not there.
///
/// # Safety
/// As [`static_file`]'s.
unsafe fn banned(r: *mut ngx_http_request_t, asks: By) -> Option<bool> {
    // SAFETY: as above
    let (addr, from, now, log) = unsafe {
        let c = (*r).connection;
        (str_of(&(*c).addr_text), var(r, "realip_remote_addr"), now(), (*c).log)
    };
    if from.is_empty() || from == addr {
        return Some(false);
    }
    let Some(ip) = address(addr) else { return Some(false) };
    let t = crate::tables::tables()?;
    let (mode, wide) = match t.banned(ip, now) {
        Answer::Yes { mode, wide } => (mode, wide),
        Answer::NotReported => return None,
        _ => return Some(false),
    };
    let refuse = mode == Mode::Enforce;
    if asks == By::Compared {
        return Some(refuse);
    }
    let shown = String::from_utf8_lossy(addr);
    let by = wide.then(|| client(ip, None)).flatten();
    let who = by.as_deref().unwrap_or(&shown);
    let n = counts();
    if let Some(n) = n {
        let of = match (asks == By::Static, refuse) {
            (true, true) => &n.refused,
            (true, false) => &n.would_refuse,
            (false, true) => &n.bans,
            (false, false) => &n.would_ban,
        };
        of.fetch_add(1, Relaxed);
    }
    if n.is_none_or(|n| said::say(&n.said, who, now as u64, LOG_SECS)) {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "[cfm] {} edge_ban ip={}{} (one line per ban per {}s)",
            if refuse { "block" } else { "would_block" },
            shown,
            by.as_ref().map_or(String::new(), |b| format!(" ban={b}")),
            LOG_SECS
        );
    }
    Some(refuse)
}

/// # Safety
/// `v` is null or a live request's.
pub unsafe fn text<'a>(v: *const ngx_http_variable_value_t) -> &'a [u8] {
    // SAFETY: as above
    unsafe {
        if v.is_null() || (*v).not_found() != 0 || (*v).data.is_null() { &[] } else { core::slice::from_raw_parts((*v).data, (*v).len() as usize) }
    }
}

/// A variable of the configuration, by its index.
///
/// # Safety
/// `r` is live, in its worker's thread; used only while it lives.
pub unsafe fn indexed<'a>(r: *mut ngx_http_request_t, index: ngx_int_t) -> &'a [u8] {
    // SAFETY: as above
    unsafe { text(ngx_http_get_indexed_variable(r, index as ngx_uint_t)) }
}

/// A variable by its name.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn find(r: *mut ngx_http_request_t, name: &'static str) -> *mut ngx_http_variable_value_t {
    let data = name.as_ptr() as *mut u8;
    // SAFETY: as above; nginx only reads the name
    unsafe { ngx_http_get_variable(r, &mut ngx_str_t { len: name.len(), data }, ngx_hash_key(data, name.len())) }
}

/// Its value; empty where there is none.
///
/// # Safety
/// As [`find`]'s; used only while the request lives.
pub unsafe fn var<'a>(r: *mut ngx_http_request_t, name: &'static str) -> &'a [u8] {
    // SAFETY: as above
    unsafe { text(find(r, name)) }
}

/// A text that lives as long as the request. None: no memory.
///
/// # Safety
/// `r` is live.
pub unsafe fn keep<'a>(r: *mut ngx_http_request_t, parts: &[&[u8]]) -> Option<&'a [u8]> {
    let all = parts.concat();
    // SAFETY: as above; room for all of it
    unsafe {
        let to = ngx_pnalloc((*r).pool, all.len().max(1)) as *mut u8;
        if to.is_null() {
            return None;
        }
        ptr::copy_nonoverlapping(all.as_ptr(), to, all.len());
        Some(core::slice::from_raw_parts(to, all.len()))
    }
}

/// A variable of the configuration, as its `set` would.
///
/// # Safety
/// `r` is live, `index` its configuration's; `to` lives as long as the request.
pub unsafe fn set(r: *mut ngx_http_request_t, index: ngx_int_t, to: &[u8]) {
    // SAFETY: as above
    unsafe {
        let v = &mut *(*r).variables.add(index as usize);
        v.set_len(to.len() as u32);
        v.set_valid(1);
        v.set_no_cacheable(0);
        v.set_not_found(0);
        v.data = to.as_ptr() as *mut u8;
    }
}

/// A header of the answer; null: no memory, and then there is none.
///
/// # Safety
/// `r` is live, its headers not sent.
pub unsafe fn header(r: *mut ngx_http_request_t, name: &'static str, value: &[u8], lower: &'static str) -> *mut ngx_table_elt_t {
    let s = |t: &'static str| ngx_str_t { len: t.len(), data: t.as_ptr() as *mut u8 };
    // one of the name, whoever set it before (the request may come by twice); of cookies as many as there are
    if name != "Set-Cookie" {
        // SAFETY: as above; nginx's list, parts of `nelts` elements each
        unsafe {
            let mut part = &raw mut (*r).headers_out.headers.part;
            while !part.is_null() {
                for i in 0..(*part).nelts as usize {
                    let h = ((*part).elts as *mut ngx_table_elt_t).add(i);
                    if (*h).hash != 0 && str_of(&*(&raw const (*h).key)).eq_ignore_ascii_case(name.as_bytes()) {
                        let Some(value) = keep(r, &[value]) else { return ptr::null_mut() };
                        (*h).value = ngx_str_t { len: value.len(), data: value.as_ptr() as *mut u8 };
                        return h;
                    }
                }
                part = (*part).next;
            }
        }
    }
    // SAFETY: as above; nginx reads the texts, which are static or the request's
    unsafe {
        let Some(value) = keep(r, &[value]) else { return ptr::null_mut() };
        let value = ngx_str_t { len: value.len(), data: value.as_ptr() as *mut u8 };
        let h = ngx_list_push(&mut (*r).headers_out.headers) as *mut ngx_table_elt_t;
        if !h.is_null() {
            h.write(ngx_table_elt_t { hash: 1 as ngx_uint_t, key: s(name), value, lowcase_key: lower.as_ptr() as *mut u8, next: ptr::null_mut() });
        }
        h
    }
}
