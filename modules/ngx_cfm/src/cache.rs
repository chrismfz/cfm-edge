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
use core::sync::atomic::{AtomicBool, Ordering};

use cfm_cache::{Answer, CREDENTIAL, Done, FRAGMENT, Line, Policies, Policy, Request, Why, Wrote, lifetime};
use ngx::ffi::{
    NGX_HTTP_CACHE_EXPIRED, NGX_HTTP_CACHE_HIT, NGX_HTTP_CACHE_MISS, NGX_HTTP_CACHE_REVALIDATED, NGX_HTTP_CACHE_STALE,
    NGX_HTTP_CACHE_UPDATING, NGX_HTTP_GET, NGX_HTTP_HEAD, ngx_command_t, ngx_conf_t, ngx_cycle_t,
    ngx_http_cache_t, ngx_http_request_t, ngx_http_upstream_state_t, ngx_http_variable_value_t, ngx_int_t, ngx_list_part_t, ngx_pnalloc, ngx_pool_cleanup_add, ngx_pool_cleanup_t, ngx_str_t, ngx_shmtx_lock, ngx_shmtx_unlock, ngx_table_elt_t, ngx_time,
};
use ngx::core::Status;

use crate::certs::MainConf;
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
    unsafe { watch::directive(cf, &mut (*(conf as *mut MainConf)).cache) }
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
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    // SAFETY: as above
    unsafe { WORKER = Watch::start(cycle, c) };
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

fn worker() -> Option<&'static Watch<Policies>> {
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
unsafe fn lines<'a>(mut part: *const ngx_list_part_t) -> Vec<&'a mut ngx_table_elt_t> {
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
fn named(h: &ngx_table_elt_t, name: &str) -> bool {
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
    let r = r as *mut ngx_http_request_t;
    // SAFETY: the request's own strings and headers, used only in this call
    unsafe {
        let host = str_of(&(*r).headers_in.server);
        let Some(p) = ps.of(host) else { return NO_POLICY };
        let version = p.page_version_of(str_of(&(*r).uri));
        if p.page.is_none() {
            return say(out, p, version, (0, 0), Err("unarmed".into()));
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
        say(out, p, version, (0, 0), cfm_cache::page(p, &q))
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
unsafe fn fetched(r: *mut c_void) -> Option<(*mut ngx_http_cache_t, bool)> {
    if !keeps() {
        return None;
    }
    // SAFETY: as above; both live as long as the request
    unsafe {
        let r = (r as *mut ngx_http_request_t).as_ref()?;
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
    // SAFETY: as above
    unsafe {
        let Some((c, _)) = fetched(r).filter(|_| secs > 0) else { return 0 };
        (*c).valid_sec = ngx_time().saturating_add(secs);
    }
    1
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_cache_keep_v1`]'s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_cache_old_v1(r: *mut c_void, secs: i64) -> c_int {
    // SAFETY: as above
    unsafe {
        let Some((c, _)) = fetched(r).filter(|_| secs > 0) else { return 0 };
        (*c).updating_sec = secs;
    }
    1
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
    // SAFETY: as above. The entry is this request's (`node`, which it holds a count of), changed
    // under the zone's lock, as nginx's own cache manager takes one out: no file any more, its size
    // given back. nginx frees or refills the entry when the requests that hold it are done, and
    // those that read the file go on with it
    unsafe {
        let Some((c, true)) = fetched(r) else { return 0 };
        let (cache, node) = ((*c).file_cache, (*c).node);
        if cache.is_null() || node.is_null() || (*c).file.name.data.is_null() {
            return 0;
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
        c_int::from(there)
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
    // SAFETY: the live request: until something is said of its answer, nothing is
    unsafe { remember(r, Some(b"not-reported")) };
    let Some(w) = worker() else { return NOT_REPORTED };
    let Some(now) = w.held() else { return NOT_REPORTED };
    // SAFETY: the request's own strings and headers, and the caller's, used only in this call; a `hash`
    // of 0 is how nginx itself takes a header out
    unsafe {
        let u = (*r).upstream;
        if u.is_null() {
            return NOT_REPORTED;
        }
        // the policy it was let in by; when that is long gone, the host's now
        let by = u64::try_from(version).ok().and_then(|v| now.version(v).or_else(|| w.before()?.version(v)));
        let edge: &[u8] =
            if edge.is_null() || edge_len == 0 { &[] } else { core::slice::from_raw_parts(edge, edge_len) };
        let copy = matches!(
            (*u).cache_status() as u32,
            NGX_HTTP_CACHE_HIT | NGX_HTTP_CACHE_STALE | NGX_HTTP_CACHE_UPDATING | NGX_HTTP_CACHE_REVALIDATED
        );
        let Some(p) = by.or_else(|| now.of(str_of(&(*r).headers_in.server))) else {
            // (it had one when it was let in)
            if copy && strip != 0 {
                for h in lines(&raw const (*r).headers_out.headers.part) {
                    let line = str_of(&h.value);
                    if named(h, "set-cookie") && !edge.split(|&c| c == b'\n').any(|l| l == line) {
                        h.hash = 0;
                    }
                }
            }
            return NO_POLICY;
        };
        let version = by.map_or_else(|| p.page_version_of(str_of(&(*r).uri)), |_| version as u64);
        let agreed = hides() && {
            let all = lines(&raw const (*r).headers_in.headers.part);
            value(&all, "cookie", b"; ").is_some_and(|c| cfm_cache::agreed(&c))
        };
        let (mut tracking, mut site, mut cookie) = (0, 0, None);
        for h in lines(&raw const (*r).headers_out.headers.part) {
            if !named(h, "set-cookie") {
                continue;
            }
            match cfm_cache::set_cookie(str_of(&h.value), edge, p, hides(), agreed) {
                Line::Tracking => {
                    tracking += 1;
                    if strip != 0 {
                        h.hash = 0;
                    }
                }
                Line::Edge => (),
                line => {
                    site += 1;
                    if copy && strip != 0 {
                        h.hash = 0;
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
        let code = say(out, p, version, (tracking, site), cfm_cache::store(&a));
        remember(r, if code == YES { None } else { Some((*out).why()) });
        code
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
