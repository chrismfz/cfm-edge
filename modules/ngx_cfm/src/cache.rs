//! `cfm_cache_policy`: CFM's Site Cache, which request may be served from a stored copy, which
//! answer may be stored and for how long (NATIVE-CACHE.md, S1 to S3; the rules are the `cfm_cache`
//! crate's).
//!
//! With `cfm_cache_policy <path>;` in the http block each worker has the policies the cfm daemon
//! writes (`/var/lib/cfm/site-cache.policy`; `watch.rs`), and CFM's Lua asks. **Nothing here stores or
//! serves anything**: nginx's `proxy_cache` does, as CFM's configuration and Lua have it. Without
//! the directive, or before there is a file, every answer is "not reported".
//!
//! ```c
//! typedef struct {
//!     int64_t version;        /* the policy's: part of the key */
//!     int64_t ttl;            /* a page's lifetime in s */
//!     uint32_t tracking;      /* Set-Cookie lines of ads and statistics in the answer */
//!     uint32_t site;          /* lines the site set for this visitor: with any, never store */
//!     uint32_t why_len;
//!     unsigned char why[144]; /* why not: [A-Za-z0-9_.:-] */
//!     uint32_t old;           /* how long after it an old copy may be given, in s */
//! } cfm_cache_v1_t;
//! int cfm_cache_page_v1(void *r, cfm_cache_v1_t *out);
//! int cfm_cache_asset_v1(void *r, cfm_cache_v1_t *out);
//! int cfm_cache_answer_v1(void *r, int64_t version, const unsigned char *edge, size_t edge_len,
//!                         int strip, cfm_cache_v1_t *out);
//! int cfm_cache_keep_v1(void *r, int64_t secs);
//! int cfm_cache_old_v1(void *r, int64_t secs);
//! int cfm_cache_drop_v1(void *r);
//! int cfm_cache_marked_v1(void *r, unsigned char *out, size_t cap);
//! ```
//!
//! -1 not reported; 0 no, `why` says why; 1 yes; 2 the host has no policy. `answer` is for a request
//! that was let in as a page, by the policy with `version`; one long gone gets the host's present
//! policy, and `version` in the answer says so. `why` is the first reason of several, so it does not
//! say whether there was a cookie: `site` does. For a site on trial (the policy file's `m`) `page` never says 1:
//! `trial` is a page it would have said 1 for, and `answer`, without `strip`, whether that one could be stored. `edge` is what the edge itself added
//! (`$cfm_edge_sc`), and with `strip` the tracking lines are taken out of the answer; out of a stored copy
//! the site's too: one it was stored with is another visitor's, whatever the rules were then. To be
//! asked in a header filter, before the headers are sent.
//!
//! `cfm_cache_keep on;` (http block, off by default) is for the last three: without it they do nothing (0),
//! and an older cfm-edge refuses a configuration whose zones count on them. They act on the copy nginx is about to store or to replace, in a header filter too, and
//! need no policy: 1 done, 0 there is none. `keep`: the answer being fetched, if it is stored, is good for
//! `secs`, whatever `proxy_cache_valid` says (nginx sends the headers first and works out the
//! lifetime after, and keeps one that is set). `old`: for `secs` after that, whoever comes gets
//! this copy at once and a new one is fetched behind (nginx's own way, which it has from an answer's
//! `stale-while-revalidate`; `patches/nginx/0009` lets such a copy have it where
//! `proxy_cache_background_update` is off for the others). `drop`: the old copy this fetch was to
//! replace is gone, for the page may not be stored any more; else nginx would go on giving it to whoever
//! comes while it is fetched again, for as long as someone does.
//!
//! **The pages that cannot be stored** are remembered (`cfm_cache::marks`): at the end of a request that the page cache fetched
//! for, this module's log handler writes why its answer was not one to store (what `answer` said last), for all workers, in
//! 2 MB of shared memory that `cfm_cache_policy` has made. `marked` asks: the length of why this page is remembered
//! (`uncacheable:setcookie:PHPSESSID`), written to `out`; 0, it is not; -1, nothing is remembered here.

//!
//! `$cfm_cache_cookie`: the request's cookies as they are to go to the site for a page that is stored: with
//! `cfm_cache_hide_consent on;` (http block, off by default) without the ones of the consent (Complianz' `cmplz_*`,
//! and those that tell other plugins of it), which then keep no page out of the cache, and without WooCommerce's
//! `woocommerce_recently_viewed`, which keeps none out where the site's policy says so (`r`). The two go together: `on` where the configuration sends the
//! variable (`proxy_set_header Cookie $cfm_cache_cookie;`), else one visitor's answer would be in everyone's page.
//!
//! `$cfm_cache_wrote`: did this request change the site (`cfm_cache::wrote`)? 1 its owner saved
//! something, 2 a customer ordered; not found otherwise. For the log, when the answer is known.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicIsize, AtomicPtr, Ordering};
use std::hash::{BuildHasher, RandomState};
use std::panic::{AssertUnwindSafe, catch_unwind};

use cfm_cache::{marks, Answer, CREDENTIAL, Done, FRAGMENT, Line, Policies, Policy, Request, Why, Wrote, lifetime};
use ngx::ffi::{
    NGX_HTTP_CACHE_EXPIRED, NGX_HTTP_CACHE_HIT, NGX_HTTP_CACHE_MISS, NGX_HTTP_CACHE_REVALIDATED, NGX_HTTP_CACHE_STALE,
    NGX_HTTP_CACHE_UPDATING, NGX_HTTP_GET, NGX_HTTP_HEAD, ngx_command_t, ngx_conf_t, ngx_cycle_t,
    ngx_http_cache_t, ngx_http_request_t, ngx_http_upstream_state_t, ngx_http_variable_value_t, ngx_int_t, ngx_list_part_t, ngx_pnalloc, ngx_pool_cleanup_add, ngx_pool_cleanup_t, ngx_str_t, ngx_array_push, ngx_http_handler_pt, ngx_http_phases_NGX_HTTP_LOG_PHASE, ngx_http_variable_t, ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_calloc, ngx_slab_pool_t, ngx_shmtx_lock, ngx_shmtx_unlock, ngx_table_elt_t, ngx_time, ngx_uint_t,
};
use ngx::core::Status;
use ngx::http::{HttpModuleMainConf, NgxHttpCoreModule};

use crate::certs::MainConf;
use crate::flow::{self, var};
use crate::shared::{sha256, str_of};
use crate::watch::{self, Conf, Held, Watch};

const NOT_REPORTED: c_int = -1;
const NO: c_int = 0;
const YES: c_int = 1;
const NO_POLICY: c_int = 2;

/// `cfm_cache_policy <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above
    unsafe {
        let m = &mut *(conf as *mut MainConf);
        m.cache_marks = ngx_shared_memory_add(cf, &mut ngx::ngx_string!("cfm_cache_marks"), ZONE, &raw mut crate::ngx_http_cfm_module as *mut c_void);
        if m.cache_marks.is_null() {
            return c"has no memory".as_ptr() as *mut c_char;
        }
        (*m.cache_marks).init = Some(init_zone);
        watch::directive(cf, &mut m.cache)
    }
}

impl Held for Policies {
    const NAME: &'static str = "cfm_cache_policy";
    const KEEPS: bool = true;

    fn open(file: Vec<u8>) -> Result<Self, String> {
        Policies::open(&file, sha256)
    }

    fn seq(&self) -> u64 {
        self.seq()
    }

    fn written(&self) -> i64 {
        self.written()
    }

    fn counts(&self, o: &mut String) {
        for (name, n) in ["static", "pages", "opted_out", "unknown", "trial", "viewed"].iter().zip(self.counts()) {
            let _ = write!(o, r#","{name}":{n}"#);
        }
    }
}

static mut WORKER: *mut Watch<Policies> = ptr::null_mut();
/// The directive is there (a worker's, for the status).
static ON: AtomicBool = AtomicBool::new(false);
/// `cfm_cache_keep on` in this process' configuration.
static KEEP: AtomicBool = AtomicBool::new(false);

/// `cfm_cache_hide_consent on` in it.
static HIDE: AtomicBool = AtomicBool::new(false);

/// In a new process.
pub fn start(keep: bool, hide: bool) {
    KEEP.store(keep, Ordering::Relaxed);
    HIDE.store(hide, Ordering::Relaxed);
}

/// `cfm_cache_hide_consent` for the module's status.
pub fn hides() -> bool {
    HIDE.load(Ordering::Relaxed)
}

/// # Safety
/// A new worker with its live cycle.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf, marks: *mut ngx_shm_zone_t) {
    // SAFETY: as above
    unsafe {
        WORKER = Watch::start(cycle, c);
        MARKS.store(if marks.is_null() { ptr::null_mut() } else { (*marks).data as *mut Marks }, Ordering::Relaxed);
        if let Some(core) = NgxHttpCoreModule::main_conf(&*cycle) {
            let named = core::slice::from_raw_parts(core.variables.elts as *const ngx_http_variable_t, core.variables.nelts);
            for (at, name) in VARS.iter().zip(VAR_NAMES) {
                let i = named.iter().position(|v| str_of(&*(&raw const v.name)) == name.as_bytes());
                at.store(i.map_or(-1, |i| i as isize), Ordering::Relaxed);
            }
            crate::answers::init_worker(named);
        }
    }
    ON.store(true, Ordering::Relaxed);
}

/// `cfm_cache_keep` for the module's status.
pub fn keeps() -> bool {
    KEEP.load(Ordering::Relaxed)
}

/// The part of the module's status: of the worker that is asked.
pub fn status(o: &mut String) {
    match worker() {
        Some(w) => w.status(o),
        None if ON.load(Ordering::Relaxed) => o.push_str(r#"{"state":"failed"}"#),
        None => o.push_str(r#"{"state":"off"}"#),
    }
}

/// What CFM's Lua has a copy of: the page cache's locations, and what is in front of a page's version in its key.
pub fn pages_status(o: &mut String) {
    let tiers: Vec<String> = TIERS.iter().map(|t| t.0.to_string()).collect();
    let _ = write!(o, r#"{{"ready":{},"tiers":[{}],"key_mark":"{}"}}"#, ready(), tiers.join(","), String::from_utf8_lossy(KEY_MARK));
}

pub fn worker() -> Option<&'static Watch<Policies>> {
    // SAFETY: as in tables.rs
    unsafe { ptr::addr_of!(WORKER).read().as_ref() }
}

#[repr(C)]
pub struct Out {
    version: i64,
    ttl: i64,
    tracking: u32,
    site: u32,
    why_len: u32,
    why: [u8; WHY_MAX],
    old: u32, // an older cfm-edge has padding here: read it only where `cfm_cache_old_v1` is
}

const WHY_MAX: usize = 144;

impl Out {
    fn new(p: &Policy, version: u64, (tracking, site): (u32, u32), why: &str) -> Self {
        let mut o = Out {
            version: i64::try_from(version).unwrap_or(0),
            ttl: p.page.map_or(0, lifetime) as i64,
            tracking,
            site,
            why_len: why.len().min(WHY_MAX) as u32,
            why: [0; WHY_MAX],
            old: p.page.map_or(0, |_| p.old) as u32,
        };
        for (to, from) in o.why.iter_mut().zip(why.bytes()) {
            *to = from;
        }
        o
    }

    fn why(&self) -> &[u8] {
        &self.why[..self.why_len as usize]
    }
}

/// # Safety
/// `out` is the caller's.
unsafe fn say(out: *mut Out, p: &Policy, version: u64, cookies: (u32, u32), what: Result<(), Why>) -> c_int {
    let (code, why) = match what {
        Ok(()) => (YES, Why::new()),
        Err(why) => (NO, why),
    };
    // SAFETY: as above
    unsafe { out.write(Out::new(p, version, cookies, &why)) };
    code
}

/// The lines of a header list, those nginx or a filter took out aside.
///
/// # Safety
/// `part` is the first of a live list, and the lines are used only while it is.
pub unsafe fn lines<'a>(mut part: *const ngx_list_part_t) -> Vec<&'a mut ngx_table_elt_t> {
    let mut all = Vec::new();
    // SAFETY: as above: parts of `nelts` elements each
    unsafe {
        while !part.is_null() {
            let elts = (*part).elts as *mut ngx_table_elt_t;
            all.extend((0..(*part).nelts as usize).map(|i| &mut *elts.add(i)).filter(|h| h.hash != 0));
            part = (*part).next;
        }
    }
    all
}

/// Is it this header (`name` in lower case)? `_` is `-` too, as in nginx's `$http_…`.
pub fn named(h: &ngx_table_elt_t, name: &str) -> bool {
    let k = str_of(&h.key);
    k.len() == name.len() && k.iter().zip(name.bytes()).all(|(&a, b)| a.to_ascii_lowercase() == b || a == b'_' && b == b'-')
}

/// A header's value, its lines joined as nginx does; None when it is not there.
fn value(all: &[&mut ngx_table_elt_t], name: &str, between: &[u8]) -> Option<Vec<u8>> {
    let v: Vec<&[u8]> = all.iter().filter(|h| named(h, name)).map(|h| str_of(&h.value)).collect();
    (!v.is_empty()).then(|| v.join(between))
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for, `out` writable. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_page_v1(r: *mut c_void, out: *mut Out) -> c_int {
    let Some(ps) = worker().and_then(Watch::held).filter(|_| !r.is_null() && !out.is_null()) else {
        return NOT_REPORTED;
    };
    // SAFETY: as above
    unsafe {
        match asked(ps, r as *mut ngx_http_request_t) {
            Some((p, version, what)) => say(out, p, version, (0, 0), what),
            None => NO_POLICY,
        }
    }
}

/// What the site's policy says of this request as a page, and the version it says it by; None: it has no policy.
///
/// # Safety
/// `r` is live, in the worker's own thread.
pub unsafe fn asked(ps: &Policies, r: *mut ngx_http_request_t) -> Option<(&Policy, u64, Result<(), Why>)> {
    // SAFETY: the request's own strings and headers, used only in this call
    unsafe {
        let host = str_of(&(*r).headers_in.server);
        let p = ps.of(host)?;
        let version = p.page_version_of(str_of(&(*r).uri));
        if p.page.is_none() {
            return Some((p, version, Err("unarmed".into())));
        }
        let all = lines(&raw const (*r).headers_in.headers.part);
        let text = |name, between: &[u8]| value(&all, name, between).unwrap_or_default();
        let any = |names: &[&str]| all.iter().any(|h| names.iter().any(|n| named(h, n)));
        let (cookie, authorization, range, accept) =
            (text("cookie", b"; "), text("authorization", b", "), text("range", b", "), text("accept", b", "));
        let q = Request {
            method: str_of(&(*r).method_name),
            path: str_of(&(*r).uri),
            args: str_of(&(*r).args),
            host,
            cookie: &cookie,
            authorization: &authorization,
            range: &range,
            accept: &accept,
            fragment: any(&FRAGMENT),
            credential: any(&CREDENTIAL),
            hidden: hides(),
        };
        Some((p, version, cfm_cache::page(p, &q)))
    }
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_cache_page_v1`]'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_asset_v1(r: *mut c_void, out: *mut Out) -> c_int {
    let Some(ps) = worker().and_then(Watch::held).filter(|_| !r.is_null() && !out.is_null()) else {
        return NOT_REPORTED;
    };
    // SAFETY: as above
    unsafe {
        let r = r as *mut ngx_http_request_t;
        let host = str_of(&(*r).headers_in.server);
        let Some(p) = ps.of(host) else { return NO_POLICY };
        let what = match (p.asset, cfm_cache::asset(p, host)) {
            (_, true) => Ok(()),
            (true, _) => Err("panel".into()),
            (false, _) => Err("unarmed".into()),
        };
        say(out, p, p.version_of(str_of(&(*r).uri)), (0, 0), what)
    }
}

/// The version of a site's static files (`path`: `$uri`), where they may come from the cache.
pub fn asset_version(host: &[u8], path: &[u8]) -> Option<u64> {
    let p = worker()?.held()?.of(host)?;
    cfm_cache::asset(p, host).then(|| p.version_of(path))
}

/// Whether this site's pages have a policy.
pub fn pages(host: &[u8]) -> bool {
    worker().and_then(Watch::held).and_then(|p| p.of(host)).is_some_and(|p| p.page.is_some())
}

/// The request's place in nginx's cache, if its answer is being fetched for it.
///
/// # Safety
/// `r` is null or a live request.
pub unsafe fn fetched(r: *mut ngx_http_request_t) -> Option<(*mut ngx_http_cache_t, bool)> {
    if !keeps() {
        return None;
    }
    // SAFETY: as above; both live as long as the request
    unsafe {
        let r = r.as_ref()?;
        let expired = match r.upstream.as_ref()?.cache_status() as u32 {
            NGX_HTTP_CACHE_MISS => false,
            NGX_HTTP_CACHE_EXPIRED => true,
            _ => return None,
        };
        // `updated`: nginx let the entry go (an answer that went on as an X-Accel-Redirect), and
        // the node may be another page's by now
        r.cache.as_ref().filter(|c| c.updated() == 0).map(|_| (r.cache, expired))
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is null or the live request the caller runs for, in a header filter.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_keep_v1(r: *mut c_void, secs: i64) -> c_int {
    crate::answers::kept(secs);
    // SAFETY: as above
    unsafe { keep_for(r as *mut ngx_http_request_t, secs).into() }
}

/// The answer being fetched, if it is stored, is good for so long. False: there is none.
///
/// # Safety
/// As [`cfm_cache_keep_v1`]'s.
pub unsafe fn keep_for(r: *mut ngx_http_request_t, secs: i64) -> bool {
    // SAFETY: as above
    unsafe {
        let Some((c, _)) = fetched(r).filter(|_| secs > 0) else { return false };
        (*c).valid_sec = ngx_time().saturating_add(secs);
    }
    true
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_cache_keep_v1`]'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_old_v1(r: *mut c_void, secs: i64) -> c_int {
    crate::answers::aged(secs);
    // SAFETY: as above
    unsafe { old_for(r as *mut ngx_http_request_t, secs).into() }
}

/// For so long after that it may be given as an old one.
///
/// # Safety
/// As [`cfm_cache_keep_v1`]'s.
pub unsafe fn old_for(r: *mut ngx_http_request_t, secs: i64) -> bool {
    // SAFETY: as above
    unsafe {
        let Some((c, _)) = fetched(r).filter(|_| secs > 0) else { return false };
        (*c).updating_sec = secs;
    }
    true
}

/// `$cfm_cache_cookie`.
///
/// # Safety
/// nginx asks for a variable of a live request.
pub unsafe extern "C" fn cookie_variable(r: *mut ngx_http_request_t, v: *mut ngx_http_variable_value_t, _: usize) -> ngx_int_t {
    // SAFETY: as above; the text is copied to the request's pool
    unsafe {
        let v = &mut *v;
        v.set_not_found(1);
        let all = lines(&raw const (*r).headers_in.headers.part);
        let Some(mut c) = value(&all, "cookie", b"; ") else { return Status::NGX_OK.into() };
        if hides() {
            if let Some(left) = cfm_cache::for_everyone(&c) {
                c = left;
            }
        }
        if c.is_empty() {
            return Status::NGX_OK.into();
        }
        let to = ngx_pnalloc((*r).pool, c.len()) as *mut u8;
        if to.is_null() {
            return Status::NGX_ERROR.into();
        }
        ptr::copy_nonoverlapping(c.as_ptr(), to, c.len());
        v.set_len(c.len() as u32);
        v.data = to;
        v.set_valid(1);
        v.set_no_cacheable(1);
        v.set_not_found(0);
    }
    Status::NGX_OK.into()
}

/// `$cfm_cache_wrote`.
///
/// # Safety
/// nginx asks for a variable of a live request.
pub unsafe extern "C" fn variable(r: *mut ngx_http_request_t, v: *mut ngx_http_variable_value_t, _: usize) -> ngx_int_t {
    // SAFETY: the request's own strings and headers, used only in this call; the text is static
    unsafe {
        let v = &mut *v;
        v.set_not_found(1);
        // nearly every request ends here
        if matches!((*r).method as u32, NGX_HTTP_GET | NGX_HTTP_HEAD) {
            return Status::NGX_OK.into();
        }
        let all = lines(&raw const (*r).headers_in.headers.part);
        let text = |name, between: &[u8]| value(&all, name, between).unwrap_or_default();
        let (cookie, authorization) = (text("cookie", b"; "), text("authorization", b", "));
        let u = (*r).upstream;
        let location = if u.is_null() { None } else { value(&lines(&raw const (*u).headers_in.headers.part), "location", b", ") };
        let d = Done {
            method: str_of(&(*r).method_name),
            path: str_of(&(*r).uri),
            args: str_of(&(*r).args),
            cookie: &cookie,
            authorization: &authorization,
            status: (*r).headers_out.status as u16,
            location: location.as_deref().unwrap_or_default(),
        };
        let text: &'static [u8] = match cfm_cache::wrote(&d) {
            Wrote::No => return Status::NGX_OK.into(),
            Wrote::Saved => b"1",
            Wrote::Ordered => b"2",
        };
        v.set_len(1);
        v.data = text.as_ptr() as *mut u8;
        v.set_valid(1);
        v.set_no_cacheable(1);
        v.set_not_found(0);
    }
    Status::NGX_OK.into()
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_cache_keep_v1`]'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_drop_v1(r: *mut c_void) -> c_int {
    crate::answers::dropped();
    // SAFETY: as above
    unsafe { drop_old(r as *mut ngx_http_request_t).into() }
}

/// The copy that this fetch was to replace goes. False: there is none.
///
/// # Safety
/// As [`cfm_cache_keep_v1`]'s.
pub unsafe fn drop_old(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above. The entry is this request's (`node`, which it holds a count of), changed
    // under the zone's lock, as nginx's own cache manager takes one out: no file any more, its size
    // given back. nginx frees or refills the entry when the requests that hold it are done, and
    // those that read the file go on with it
    unsafe {
        let Some((c, true)) = fetched(r) else { return false };
        let (cache, node) = ((*c).file_cache, (*c).node);
        if cache.is_null() || node.is_null() || (*c).file.name.data.is_null() {
            return false;
        }
        let lock = &raw mut (*(*cache).shpool).mutex;
        ngx_shmtx_lock(lock);
        let there = (*node).exists() != 0;
        if there {
            (*node).set_exists(0);
            (*(*cache).sh).size -= (*node).fs_size;
            (*node).fs_size = 0;
            // (nginx's name ends in a zero.) A newer copy another request just put there may go
            // with it: that one is fetched again
            unlink((*c).file.name.data as *const c_char);
        }
        ngx_shmtx_unlock(lock);
        there
    }
}

unsafe extern "C" {
    fn unlink(path: *const c_char) -> c_int;
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_cache_page_v1`]'s, in a header filter; `edge` is null or readable for `edge_len`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_answer_v1(
    r: *mut c_void,
    version: i64,
    edge: *const u8,
    edge_len: usize,
    strip: c_int,
    out: *mut Out,
) -> c_int {
    if r.is_null() || out.is_null() {
        return NOT_REPORTED;
    }
    let r = r as *mut ngx_http_request_t;
    // SAFETY: the live request, and the caller's own memory
    unsafe {
        let edge: &[u8] =
            if edge.is_null() || edge_len == 0 { &[] } else { core::slice::from_raw_parts(edge, edge_len) };
        let j = Judged::of(r, version, edge);
        crate::answers::asked(version, strip != 0, j.code);
        if strip != 0 {
            j.strip();
        }
        j.remember(r);
        if let Some(o) = j.out {
            out.write(o);
        }
        j.code
    }
}

/// What the rules say of the answer of a request that was let in as a page. Nothing is done about it yet.
pub struct Judged {
    pub code: c_int,
    /// where [`code`](Judged::code) is a yes or a no
    pub out: Option<Out>,
    /// the `Set-Cookie` lines that are not to reach this visitor
    pub goes: Vec<*mut ngx_table_elt_t>,
    /// a panic: nothing may be stored
    pub failed: bool,
}

impl Judged {
    /// `version`: of the policy it was let in by; `edge`: the lines the edge itself added.
    ///
    /// # Safety
    /// `r` is live, in a header filter, in the worker's own thread; what is in here is used before the headers are sent.
    pub unsafe fn of(r: *mut ngx_http_request_t, version: i64, edge: &[u8]) -> Judged {
        // SAFETY: as above
        unsafe {
            match catch_unwind(AssertUnwindSafe(|| judge(r, version, edge))) {
                Ok(j) => j,
                Err(_) => {
                    crate::answers::failed(r);
                    Judged { code: NOT_REPORTED, out: None, goes: unsaid(r, edge), failed: true }
                }
            }
        }
    }

    /// For [`cfm_cache::answered::deed`]; None: nothing was said.
    pub fn said(&self) -> Option<cfm_cache::answered::Said> {
        self.out.as_ref().map(|o| cfm_cache::answered::Said { yes: self.code == YES, own: o.site > 0, secs: o.ttl.max(0) as u64, old: o.old.into() })
    }

    /// Why it may not be stored, or that it may.
    pub fn stored(&self) -> Result<(), &str> {
        match &self.out {
            _ if self.code == YES => Ok(()),
            Some(o) => Err(core::str::from_utf8(o.why()).unwrap_or("_")),
            None => Err("not-reported"),
        }
    }

    pub fn unsaid(&self) -> bool {
        self.code == NOT_REPORTED
    }

    /// The lines go.
    ///
    /// # Safety
    /// The request is live and its headers are not sent.
    pub unsafe fn strip(&self) {
        for &h in &self.goes {
            // SAFETY: a line of the request's list, which never moves one; a `hash` of 0 is how nginx itself takes one out
            unsafe { (*h).hash = 0 };
        }
    }

    /// For the log phase.
    ///
    /// # Safety
    /// As [`Judged::of`]'s.
    pub unsafe fn remember(&self, r: *mut ngx_http_request_t) {
        // SAFETY: as above
        unsafe { remember(r, self.stored().err().map(str::as_bytes)) };
    }
}

/// Is the answer one that nginx had stored?
///
/// # Safety
/// `r` is live.
unsafe fn is_copy(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        (*r).upstream.as_ref().is_some_and(|u| {
            matches!(u.cache_status() as u32, NGX_HTTP_CACHE_HIT | NGX_HTTP_CACHE_STALE | NGX_HTTP_CACHE_UPDATING | NGX_HTTP_CACHE_REVALIDATED)
        })
    }
}

/// Nobody can say what the cookies of this answer are. Of a copy they are another visitor's, and all go but the edge's own.
///
/// # Safety
/// As [`Judged::of`]'s.
unsafe fn unsaid(r: *mut ngx_http_request_t, edge: &[u8]) -> Vec<*mut ngx_table_elt_t> {
    // SAFETY: as above
    unsafe {
        if !is_copy(r) {
            return Vec::new();
        }
        lines(&raw const (*r).headers_out.headers.part)
            .into_iter()
            .filter(|h| named(h, "set-cookie") && !edge.split(|&c| c == b'\n').any(|l| l == str_of(&h.value)))
            .map(|h| h as *mut ngx_table_elt_t)
            .collect()
    }
}

/// # Safety
/// As [`Judged::of`]'s.
unsafe fn judge(r: *mut ngx_http_request_t, version: i64, edge: &[u8]) -> Judged {
    // SAFETY: the request's own strings and headers, used only in this call
    unsafe {
        #[cfg(feature = "faults")]
        if str_of(&(*r).args).windows(16).any(|w| w == b"cfm_fault=answer") {
            panic!("asked for");
        }
        let no = |code| Judged { code, out: None, goes: unsaid(r, edge), failed: false };
        let u = (*r).upstream;
        let Some((w, now)) = worker().and_then(|w| Some((w, w.held()?))).filter(|_| !u.is_null()) else { return no(NOT_REPORTED) };
        // the policy it was let in by; when that is long gone, the host's now
        let by = u64::try_from(version).ok().and_then(|v| now.version(v).or_else(|| w.before()?.version(v)));
        // (it had one when it was let in)
        let Some(p) = by.or_else(|| now.of(str_of(&(*r).headers_in.server))) else { return no(NO_POLICY) };
        let copy = is_copy(r);
        let version = by.map_or_else(|| p.page_version_of(str_of(&(*r).uri)), |_| version as u64);
        let agreed = hides() && {
            let all = lines(&raw const (*r).headers_in.headers.part);
            value(&all, "cookie", b"; ").is_some_and(|c| cfm_cache::agreed(&c))
        };
        let (mut tracking, mut site, mut cookie, mut goes) = (0, 0, None, Vec::new());
        for h in lines(&raw const (*r).headers_out.headers.part) {
            if !named(h, "set-cookie") {
                continue;
            }
            match cfm_cache::set_cookie(str_of(&h.value), edge, p, hides(), agreed) {
                Line::Tracking => {
                    tracking += 1;
                    goes.push(h as *mut _);
                }
                Line::Edge => (),
                line => {
                    site += 1;
                    if copy {
                        goes.push(h as *mut _);
                    }
                    cookie = cookie.or(Some(line));
                }
            }
        }
        let all = lines(&raw const (*u).headers_in.headers.part);
        let text = |name| value(&all, name, b", ").unwrap_or_default();
        let (length, cache_control, accel_expires, accel_buffering, vary) =
            (text("content-length"), text("cache-control"), text("x-accel-expires"), text("x-accel-buffering"), text("vary"));
        // as $upstream_status: an origin's 103 before its answer stays the status there, and the
        // configuration's rule reads that; a copy from the cache has no try
        let tries = (*r).upstream_states;
        let status = match tries.as_ref() {
            Some(t) if t.nelts == 1 => (*(t.elts as *const ngx_http_upstream_state_t)).status as u16,
            Some(t) if t.nelts > 1 => 0, // a list of them is no one status
            _ => (*u).headers_in.status_n as u16,
        };
        let a = Answer {
            status,
            length: &length,
            cache_control: &cache_control,
            accel_expires: &accel_expires,
            accel_buffering: &accel_buffering,
            vary: &vary,
            session: ["cart-token", "woocommerce-session"].iter().any(|n| !text(n).is_empty()),
            cookie: cookie.as_ref(),
        };
        let (code, why) = match cfm_cache::store(&a) {
            Ok(()) => (YES, Why::new()),
            Err(why) => (NO, why),
        };
        Judged { code, out: Some(Out::new(p, version, (tracking, site), &why)), goes, failed: false }
    }
}

/// What was said of the answer of a request, for its log line; in its pool, found by the cleanup's handler. It
/// outlives an internal redirect, which empties the request's own contexts.
unsafe extern "C" fn remembered(_: *mut c_void) {}

/// # Safety
/// `r` is live. A subrequest's answer is not the visitor's.
unsafe fn remember(r: *mut ngx_http_request_t, why: Option<&[u8]>) {
    // SAFETY: as above; the bytes are copied into the request's pool
    unsafe {
        if (*r).main != r {
            return;
        }
        let mut cln = note_of(r);
        if cln.is_null() {
            if why.is_none() {
                return;
            }
            cln = ngx_pool_cleanup_add((*r).pool, size_of::<ngx_str_t>());
            if cln.is_null() {
                return;
            }
            (*cln).handler = Some(remembered);
        }
        let to = (*cln).data as *mut ngx_str_t;
        *to = ngx_str_t { len: 0, data: ptr::null_mut() };
        if let Some(why) = why {
            let data = ngx_pnalloc((*r).pool, why.len().max(1)) as *mut u8;
            if !data.is_null() {
                ptr::copy_nonoverlapping(why.as_ptr(), data, why.len());
                *to = ngx_str_t { len: why.len(), data };
            }
        }
    }
}

/// # Safety
/// `r` is live.
unsafe fn note_of(r: *mut ngx_http_request_t) -> *mut ngx_pool_cleanup_t {
    // SAFETY: its own pool's list
    unsafe {
        let mut cln = (*(*r).pool).cleanup;
        while !cln.is_null() {
            let ours: unsafe extern "C" fn(*mut c_void) = remembered;
            if (*cln).handler.is_some_and(|h| ptr::fn_addr_eq(h, ours)) {
                break;
            }
            cln = (*cln).next;
        }
        cln
    }
}

/// Why the answer of this request could not be stored; None: it could, or nobody asked.
///
/// # Safety
/// `r` is live, and the bytes are its pool's.
pub unsafe fn unstorable<'a>(r: *mut ngx_http_request_t) -> Option<&'a [u8]> {
    // SAFETY: as above
    unsafe {
        let cln = note_of(r);
        let why = (!cln.is_null()).then(|| *((*cln).data as *const ngx_str_t))?;
        (!why.data.is_null()).then(|| core::slice::from_raw_parts(why.data, why.len))
    }
}

/// The remembered pages, in shared memory.
#[repr(C)]
pub struct Marks {
    magic: u64,
    pool: *mut ngx_slab_pool_t,
    places: *mut marks::Place,
    /// in front of what is hashed: nobody outside knows which places a page can be in, and so how to push its mark out
    key: [u8; 16],
    /// what became of the answers (answers.rs)
    answers: crate::answers::Counts,
}

const MAGIC: u64 = 0x4346_4d4d_4152_4b33; // "CFMMARK3"
const PLACES: usize = 32_768;
/// An eighth more for the pool's own pages.
const ZONE: usize = PLACES * size_of::<marks::Place>() / 8 * 9;
static MARKS: AtomicPtr<Marks> = AtomicPtr::new(ptr::null_mut());

/// In the master; `data` is ours when a reload keeps the zone. It never fails: without it nothing is remembered.
unsafe extern "C" fn init_zone(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        let mut m = data as *mut Marks;
        if m.is_null() || (*m).magic != MAGIC {
            let pool = (*zone).shm.addr as *mut ngx_slab_pool_t;
            m = ngx_slab_calloc(pool, size_of::<Marks>()) as *mut Marks;
            let places = ngx_slab_calloc(pool, PLACES * size_of::<marks::Place>()) as *mut marks::Place;
            if m.is_null() || places.is_null() {
                m = ptr::null_mut();
            } else {
                // from the system; a reload keeps it with the places
                let key = [(); 2].map(|()| RandomState::new().hash_one(MAGIC).to_ne_bytes()).concat();
                m.write(Marks { magic: MAGIC, pool, places, key: key.try_into().unwrap_or_default(), answers: Default::default() });
            }
        }
        (*zone).data = m as *mut c_void;
    }
    Status::NGX_OK.into()
}

/// The counts of the answers, in the same memory.
pub fn answers() -> Option<&'static crate::answers::Counts> {
    // SAFETY: the zone outlives the worker's cycle, and only the atomics in them change
    unsafe { MARKS.load(Ordering::Relaxed).as_ref().map(|m| &m.answers) }
}

/// The places, alone, and nginx's clock.
fn locked<T>(f: impl FnOnce(&mut [marks::Place], u64) -> T) -> Option<T> {
    let m = MARKS.load(Ordering::Relaxed);
    if m.is_null() {
        return None;
    }
    // SAFETY: the zone's own, mapped where the master made it; the lock makes them this process's alone, and nothing in `f` comes
    // back here. The master lets go of the lock of a worker that dies with it
    unsafe {
        let lock = &raw mut (*(*m).pool).mutex;
        ngx_shmtx_lock(lock);
        let got = f(core::slice::from_raw_parts_mut((*m).places, PLACES), crate::ask::ms());
        ngx_shmtx_unlock(lock);
        Some(got)
    }
}

/// What a page is stored under, but for its version: a purge does not change what the site sends.
///
/// # Safety
/// `r` is live, in the worker's own thread.
unsafe fn mark_of(r: *mut ngx_http_request_t) -> Option<marks::Hash> {
    // SAFETY: as above
    unsafe {
        let m = MARKS.load(Ordering::Relaxed).as_ref()?;
        let host = var(r, "host");
        let all = [&m.key[..], var(r, "server_addr"), b"|", var(r, "scheme"), b"|", var(r, "cf_xfp"), b"://", host, str_of(&(*r).unparsed_uri)].concat();
        sha256(&all)?.first_chunk().copied()
    }
}

/// Why this page is remembered as one that cannot be stored.
///
/// # Safety
/// As [`mark_of`]'s.
pub unsafe fn marked(r: *mut ngx_http_request_t) -> Option<Vec<u8>> {
    // SAFETY: as above
    let h = unsafe { mark_of(r) }?;
    locked(|places, now| marks::get(places, &h, now))?
}

/// See the module's text.
///
/// # Safety
/// `r` is null or the live request the caller runs for; `out` has room for `cap` bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_marked_v1(r: *mut c_void, out: *mut u8, cap: usize) -> c_int {
    if r.is_null() || out.is_null() || MARKS.load(Ordering::Relaxed).is_null() {
        return NOT_REPORTED;
    }
    // SAFETY: as above
    unsafe {
        let Some(why) = marked(r as *mut ngx_http_request_t) else { return 0 };
        let n = why.len().min(cap);
        ptr::copy_nonoverlapping(why.as_ptr(), out, n);
        n as c_int
    }
}

/// The log handler, where the configuration has the directive. False: no memory.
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
        *h = Some(log_phase);
    }
    true
}

/// The last of `$upstream_status`, which is the answer's; 0: there is none.
///
/// # Safety
/// `r` is live.
pub unsafe fn last_status(r: *mut ngx_http_request_t) -> u16 {
    // SAFETY: as above
    unsafe { (*r).upstream_states.as_ref().filter(|t| t.nelts > 0).map_or(0, |t| (*(t.elts as *const ngx_http_upstream_state_t).add(t.nelts - 1)).status as u16) }
}

/// A page that was fetched and could not be stored is remembered. One that could have been and was not (its wait for the lock
/// timed out) is not, nor one that nothing was said of.
unsafe extern "C" fn log_phase(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls it with a request that is over, its memory still there
    unsafe {
        let u = (*r).upstream;
        let expired = match if u.is_null() { 0 } else { (*u).cache_status() as u32 } {
            NGX_HTTP_CACHE_MISS => false,
            NGX_HTTP_CACHE_EXPIRED => true,
            _ => return Status::NGX_DECLINED.into(),
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if (*r).main != r || var(r, "cfm_upstream") != PAGES {
                return;
            }
            let Some(why) = unstorable(r).filter(|w| *w != b"not-reported") else { return };
            if let (Some(lasts), Some(h)) = (marks::lasts(last_status(r), expired), mark_of(r)) {
                locked(|places, now| marks::put(places, &h, why, now, lasts));
            }
        }));
    }
    Status::NGX_DECLINED.into()
}

/// `$cfm_upstream` in a location of the page cache.
pub const PAGES: &[u8] = b"cfm_apache_micro";

/// The configuration's variables that a page's way to the cache sets or reads; where one is not there, `cfm.lua` has the
/// request.
const VAR_NAMES: [&str; 7] = ["cfm_cache_skip", "cfm_cache_gen", "cfm_micro_why", "cfm_micro_conf", "cfm_micro_max", "cfm_sc_unsafe", "cfm_edge_sc"];
pub static VARS: [AtomicIsize; 7] = [const { AtomicIsize::new(-1) }; 7];
const SKIP: usize = 0;
pub const GEN: usize = 1;
pub const WHY: usize = 2;
pub const CONF: usize = 3;
pub const UNSAFE: usize = 5;
pub const EDGE: usize = 6;

/// Can a page of a site that has them go its way here?
fn ready() -> bool {
    !MARKS.load(Ordering::Relaxed).is_null() && VARS.iter().all(|v| v.load(Ordering::Relaxed) >= 0)
}

/// A request of a site with pages, which this configuration has another way for than [`way`] knows: it is without a variable,
/// or its page cache has other locations.
///
/// # Safety
/// `r` is live, in this module's access handler.
pub unsafe fn unknown(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe { pages(str_of(&(*r).headers_in.server)) && (!ready() || var(r, "cfm_micro_conf") == b"1" && var(r, "cfm_micro_max") != LARGEST) }
}

/// The configuration's locations of the page cache, by the most seconds that a copy is there, its time as an old one included:
/// `cfm_cache.lua`'s MICRO_BUCKETS (`tests/cfm-conf.sh` holds the two to each other, by the status, and KEY_MARK).
const TIERS: [(u64, &str); 4] = [(60, "@cfm_micro_60s"), (300, "@cfm_micro_300s"), (3600, "@cfm_micro_3600s"), (86400, "@cfm_micro_86400s")];
const LARGEST: &[u8] = b"86400";

/// In front of the version in a page's key: `cfm_cache.lua`'s MICRO_KEY_MARK, and its reason.
pub const KEY_MARK: &[u8] = b"t2";

/// A request that passes goes to its site: from the page cache? The location to go on in, its variables set; or None, and why
/// not is in the log line where the site has the page cache on. As `cfm.lua`'s `micro_cache_target`. One that nginx
/// sent here by another URI (an X-Accel-Redirect, an `error_page`) never: what it would be stored under says the first one.
///
/// # Safety
/// `r` is live, in this module's access handler, on its way to the site.
pub unsafe fn way(r: *mut ngx_http_request_t, cleared: bool) -> Option<&'static str> {
    // SAFETY: as above; what is set is static, or in the request's pool
    unsafe {
        let node = crate::node::held().and_then(|n| n.whole()).filter(|n| n.cache)?;
        let at = |i: usize| VARS[i].load(Ordering::Relaxed) as ngx_int_t;
        if !ready() {
            return None;
        }
        let (p, version, what) = asked(worker()?.held()?, r)?;
        p.page?;
        let say = |why: &[u8]| {
            let why: Vec<u8> = why.iter().take(80).map(|&c| if c.is_ascii_alphanumeric() || b"_.:-".contains(&c) { c } else { b'_' }).collect();
            if let Some(why) = flow::keep(r, &[&why]) {
                flow::set(r, at(WHY), why);
            }
            None
        };
        // (a handshake stays in its location: those of the page cache do not carry it on)
        if var(r, "cfm_ws_upgrade") == b"websocket" {
            return say(b"websocket");
        }
        if !node.pages || var(r, "scheme") != b"https" || var(r, "cfm_micro_conf") != b"1" || var(r, "cfm_micro_max") != LARGEST || cfm_request_internal(r) != 0 {
            return None;
        }
        let what = what.and_then(|()| marked(r).map_or(Ok(()), |w| Err(String::from_utf8_lossy(&w).into_owned())));
        let gen_ = flow::keep(r, &[KEY_MARK, version.to_string().as_bytes()])?;
        if let Err(why) = what {
            if why == "trial" {
                // (for the header filter, which asks whether the answer could have been stored; no copy is asked for)
                flow::set(r, at(GEN), gen_);
            }
            return say(why.as_bytes());
        }
        // its new cookie is not among the edge's own lines (`cfm_clear_guard off`): no copy may have it
        if cleared && var(r, "cfm_edge_sc").is_empty() {
            return say(b"clearance");
        }
        flow::set(r, at(SKIP), b"0");
        flow::set(r, at(GEN), gen_);
        let secs = p.page.map_or(0, lifetime) + p.old;
        Some(TIERS.iter().find(|t| secs <= t.0).unwrap_or(&TIERS[3]).1)
    }
}

/// The WAF has something against the request, which goes to its site: no copy is asked for and none is made, and the log line says why where the
/// site has the page cache on. As `cfm.lua`'s `micro_skip("waf")`.
///
/// # Safety
/// As [`way`]'s.
pub unsafe fn flagged(r: *mut ngx_http_request_t) {
    // SAFETY: as above
    unsafe {
        let on = crate::node::held().and_then(|n| n.whole()).is_some_and(|n| n.cache) && ready();
        let page = || asked(worker()?.held()?, r)?.0.page;
        if on && page().is_some() {
            flow::set(r, VARS[WHY].load(Ordering::Relaxed) as ngx_int_t, b"waf");
        }
    }
}

unsafe extern "C" {
    /// `request.c`: nginx sent the request here by an internal redirect, or a `rewrite … last`. 0: no.
    pub fn cfm_request_internal(r: *mut ngx_http_request_t) -> ngx_uint_t;
}
