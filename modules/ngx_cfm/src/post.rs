//! `cfm_post <size>;`: a POST that meets a challenge is kept while its visitor solves it, and put back in the place of the GET that
//! comes back for it (NATIVE-FLOW.md, step 4). CFM's `cfm.lua` did. What is kept, for how long and whose it is, is
//! `cfm_flow::kept`; it has shared memory of its own, so nothing that waits here can push out a ban.
//!
//! So far `cfm.lua` says when: which request is challenged, and that a body was read (both calls want `ngx.req.read_body()` first).
//!
//! ```c
//! typedef struct { const unsigned char *data; size_t len; } cfm_post_str_t;
//! int cfm_post_keep_v1(void *r, unsigned char *token);                      /* room for 38 */
//! int cfm_post_back_v1(void *r, cfm_post_str_t *body, cfm_post_str_t *uri);
//! int cfm_post_same_v1(void *r, const cfm_post_str_t *token, const cfm_post_str_t *theirs, int n);
//! void cfm_post_told_v1(int enabled, uint64_t longest, uint64_t secs);
//! ```
//!
//! `told`, once in a worker: what the node sets (`CFM_POST_RESUME_ENABLE`, `_MAX_LEN`, `_TTL_SEC`): is a form kept at all, the longest body, for how long (an hour at
//! the most). Without it cfm-edge does no request with a body itself, and keeps what `cfm.lua` gives it for 90 s.
//!
//! `keep`: 1, `token` is its token for the address (`cfm_rt=`); 0, this request is not kept (no POST, another type, no body, one that
//! is too long or lies in a file, no room); -1, there is no `cfm_post`. `back`: 1, the request is now the POST as it was sent, with its method, address, type and body;
//! 0, there is none for this client on this host with this path, or this is no plain GET, and the request is as it was; -1 as above. `body` and `uri` are the request's own from then on.
//! `same`: CFM's Lua put one back that it had kept itself (`theirs`: the address, the path, the type, the body). 0: the one that was
//! kept here with it is the same; it is gone after this. It counts.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write as _;
use core::ptr;
use std::borrow::Cow;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering::Relaxed};

use cfm_flow::kept::{self, BLOCK, Entry, Id, KEPT_MS, LONGEST_MS, No, Owner, Post, Store};
use ngx::core::Status;
use ngx::ffi::{
    NGX_HTTP_GET, NGX_HTTP_POST, NGX_LOG_WARN, ngx_alloc_chain_link, ngx_command_t, ngx_conf_t, ngx_create_temp_buf, ngx_hash_key, ngx_http_request_t,
    ngx_int_t, ngx_list_push, ngx_parse_size, ngx_pnalloc, ngx_pool_t, ngx_shared_memory_add, ngx_shm_zone_t, ngx_shmtx_lock,
    ngx_shmtx_unlock, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t, ngx_table_elt_t,
};
use ngx::{ngx_log_error, ngx_string};

use crate::flow::var;
use crate::shared::str_of;

const MIN: usize = 1 << 20;
const MAX: usize = 1 << 30;
const MAGIC: u64 = 0x4346_4d50_4f53_3031; // "CFMPOS01"

/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above
    unsafe {
        let c = &mut (*(conf as *mut crate::certs::MainConf)).post;
        if !c.is_null() {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let size = ngx_parse_size(((*(*cf).args).elts as *mut ngx_str_t).add(1));
        if size < MIN as isize || size > MAX as isize {
            return c"has an invalid size (1m to 1g)".as_ptr() as *mut c_char;
        }
        let blocks = size as usize / BLOCK;
        // (what says whose each block is, the entries, and the slab's own pages)
        let all = blocks * (BLOCK + size_of::<Owner>()) + kept::entries(blocks) * size_of::<Entry>();
        let zone = ngx_shared_memory_add(cf, &mut ngx_string!("cfm_post"), all / 32 * 33 + (256 << 10), &raw mut crate::ngx_http_cfm_module as *mut c_void);
        if zone.is_null() {
            return c"has no memory".as_ptr() as *mut c_char;
        }
        (*zone).init = Some(init_zone);
        BLOCKS.store(blocks as u64, Relaxed);
        *c = zone;
    }
    ptr::null_mut()
}

/// The blocks of the configuration being read, for `init_zone`, which the same process calls after it.
static BLOCKS: AtomicU64 = AtomicU64::new(0);

/// All workers', since the edge's start. A reload with the same size keeps it, and the POSTs in it.
#[repr(C)]
struct Shared {
    magic: u64,
    pool: *mut ngx_slab_pool_t,
    /// under the pool's lock, as `next` and what the three point to
    last: u64,
    next: u64,
    entries: *mut Entry,
    owners: *mut Owner,
    bytes: *mut u8,
    blocks: usize,
    counts: [AtomicU64; COUNTS.len()],
}

const COUNTS: [&str; 10] = ["kept", "back", "not_theirs", "refused", "pushed_out", "same", "differ", "failed", "unfit", "gone"];
const KEPT: usize = 0;
const BACK: usize = 1;
/// a token that finds nothing: too late, another client's, or taken before
const NOT_THEIRS: usize = 2;
/// one that would be kept, but there was no room
const REFUSED: usize = 3;
const PUSHED_OUT: usize = 4;
const SAME: usize = 5;
const DIFFER: usize = 6;
const FAILED: usize = 7;
/// a request with a token that cannot be made the POST: another path than its, or no plain GET
const UNFIT: usize = 8;
/// compared: cfm.lua had it still, and here it was not there any more
const GONE: usize = 9;

static SHARED: AtomicPtr<Shared> = AtomicPtr::new(ptr::null_mut());

fn count(what: usize, n: u64) {
    // SAFETY: the zone outlives the worker's cycle; only its atomics change through this
    if let Some(s) = unsafe { SHARED.load(Relaxed).as_ref() } {
        s.counts[what].fetch_add(n, Relaxed);
    }
}

/// In the master; `data` is ours when a reload keeps the zone, which it does only at the same size.
unsafe extern "C" fn init_zone(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        if !data.is_null() && (*(data as *const Shared)).magic == MAGIC {
            (*zone).data = data;
            return Status::NGX_OK.into();
        }
        let pool = (*zone).shm.addr as *mut ngx_slab_pool_t;
        let blocks = BLOCKS.load(Relaxed) as usize;
        let s = ngx_slab_calloc(pool, size_of::<Shared>()) as *mut Shared;
        let entries = ngx_slab_calloc(pool, kept::entries(blocks) * size_of::<Entry>()) as *mut Entry;
        let owners = ngx_slab_calloc(pool, blocks * size_of::<Owner>()) as *mut Owner;
        let bytes = ngx_slab_calloc(pool, blocks * BLOCK) as *mut u8;
        if s.is_null() || entries.is_null() || owners.is_null() || bytes.is_null() {
            return Status::NGX_ERROR.into();
        }
        ((*s).pool, (*s).entries, (*s).owners, (*s).bytes, (*s).blocks, (*s).magic) = (pool, entries, owners, bytes, blocks, MAGIC);
        (*zone).data = s as *mut c_void;
    }
    Status::NGX_OK.into()
}

/// # Safety
/// A new worker, with the zone of its cycle or null.
pub unsafe fn init_worker(zone: *mut ngx_shm_zone_t) {
    // SAFETY: as above
    SHARED.store(if zone.is_null() { ptr::null_mut() } else { unsafe { (*zone).data as *mut Shared } }, Relaxed);
}

/// The store, alone. None: there is no `cfm_post`.
fn locked<T>(f: impl FnOnce(&mut Store) -> T) -> Option<T> {
    let s = SHARED.load(Relaxed);
    if s.is_null() {
        return None;
    }
    // SAFETY: the zone's own, mapped where the master made it; the lock makes it this process's alone, and nothing in `f` comes back
    // here. It is let go of when `f` panics too; the master does it for a worker that dies with it
    unsafe {
        struct Lock(*mut ngx::ffi::ngx_shmtx_t);
        impl Drop for Lock {
            fn drop(&mut self) {
                // SAFETY: taken below
                unsafe { ngx_shmtx_unlock(self.0) }
            }
        }
        let lock = &raw mut (*(*s).pool).mutex;
        ngx_shmtx_lock(lock);
        let _lock = Lock(lock);
        Some(f(&mut Store {
            last: &mut *(&raw mut (*s).last),
            next: &mut *(&raw mut (*s).next),
            entries: core::slice::from_raw_parts_mut((*s).entries, kept::entries((*s).blocks)),
            owners: core::slice::from_raw_parts_mut((*s).owners, (*s).blocks),
            bytes: core::slice::from_raw_parts_mut((*s).bytes, (*s).blocks * BLOCK),
        }))
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Str {
    data: *const u8,
    len: usize,
}

impl Str {
    fn of(s: &[u8]) -> Str {
        Str { data: s.as_ptr(), len: s.len() }
    }

    /// # Safety
    /// It holds `len` bytes, or none.
    unsafe fn get<'a>(&self) -> &'a [u8] {
        // SAFETY: as above
        if self.data.is_null() { &[] } else { unsafe { core::slice::from_raw_parts(self.data, self.len) } }
    }
}

/// Whose request it is.
///
/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn owner<'a>(r: *mut ngx_http_request_t) -> (&'a [u8], &'a [u8]) {
    // SAFETY: as above; the request's own strings
    unsafe { (str_of(&*(&raw const (*(*r).connection).addr_text)), var(r, "host")) }
}

/// The body that was read. None: there is none, it is too long, or (a part of) it lies in a file.
///
/// # Safety
/// `r` is live and its body read.
unsafe fn body<'a>(r: *mut ngx_http_request_t) -> Option<Cow<'a, [u8]>> {
    // SAFETY: as above
    unsafe { crate::body::memory(r) }.filter(|b| b.len() <= kept::BODY)
}

/// # Safety
/// As [`body`]'s. `anew`: it was kept a moment ago, and counted.
unsafe fn keep(r: *mut ngx_http_request_t, anew: bool) -> Option<String> {
    // SAFETY: as above; nginx's own strings
    unsafe {
        if (*r).method != NGX_HTTP_POST as usize {
            return None;
        }
        let Some(h) = (*r).headers_in.content_type.as_ref().filter(|h| h.next.is_null()) else { return None };
        let ctype = str_of(&*(&raw const h.value));
        if !kept::type_is_kept(ctype) {
            return None;
        }
        let body = body(r)?;
        let (ip, host) = owner(r);
        let (uri, path) = (str_of(&*(&raw const (*r).unparsed_uri)), str_of(&*(&raw const (*r).uri)));
        if !uri.starts_with(b"/") {
            return None;
        }
        let mut id: Id = [0; 16];
        if RAND_bytes(id.as_mut_ptr(), id.len() as c_int) != 1 {
            return None;
        }
        let got = locked(|s| s.keep(&Post { ip, host, uri, path, ctype, body: &body }, id, crate::ask::ms(), settings().map_or(KEPT_MS, |s| s.ms)))?;
        let Some((at, gone)) = got else {
            count(REFUSED, 1);
            return None;
        };
        count(KEPT, u64::from(!anew));
        count(PUSHED_OUT, gone as u64);
        Some(kept::token(at, &id))
    }
}

unsafe extern "C" {
    /// OpenSSL's, from the static libcrypto nginx links
    fn RAND_bytes(buf: *mut u8, num: c_int) -> c_int;
}

/// A text of the request's own, with a NUL behind it, as nginx has a header's.
///
/// # Safety
/// `pool` is the live request's.
unsafe fn text(pool: *mut ngx_pool_t, s: &[u8]) -> Option<ngx_str_t> {
    // SAFETY: as above; room for all of it
    unsafe {
        let to = ngx_pnalloc(pool, s.len() + 1) as *mut u8;
        if to.is_null() {
            return None;
        }
        ptr::copy_nonoverlapping(s.as_ptr(), to, s.len());
        *to.add(s.len()) = 0;
        Some(ngx_str_t { len: s.len(), data: to })
    }
}

/// The header with this value: the one that is there, or a new one.
///
/// # Safety
/// As [`text`]'s; `at` is where nginx keeps this header of `r`.
unsafe fn header(r: *mut ngx_http_request_t, at: *mut *mut ngx_table_elt_t, key: &'static str, low: &'static str, value: ngx_str_t) -> Option<()> {
    // SAFETY: as above; the names are static, and nginx does not write to them
    unsafe {
        if (*at).is_null() {
            let h = ngx_list_push(&raw mut (*r).headers_in.headers) as *mut ngx_table_elt_t;
            if h.is_null() {
                return None;
            }
            ptr::write_bytes(h, 0, 1);
            (*h).hash = ngx_hash_key(low.as_ptr() as *mut u8, low.len());
            (*h).key = ngx_str_t { len: key.len(), data: key.as_ptr() as *mut u8 };
            (*h).lowcase_key = low.as_ptr() as *mut u8;
            (*h).value = value;
            *at = h;
        } else {
            (**at).value = value;
        }
    }
    Some(())
}

/// Is it the plain GET that a browser follows an address with? Its body was read: there was none, or only its end.
///
/// # Safety
/// As [`body`]'s.
unsafe fn plain_get(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        let h = &(*r).headers_in;
        // (HTTP/0.9 has no headers, and nginx no list for them: none can be put in)
        !h.headers.last.is_null()
            && (*r).method == NGX_HTTP_GET as usize
            && (*r).request_body.as_ref().is_some_and(|b| b.temp_file.is_null()) && body(r).is_none()
            && h.content_length_n <= 0
            && h.transfer_encoding.is_null()
            && h.content_type.as_ref().is_none_or(|h| h.next.is_null())
    }
}

/// # Safety
/// As [`body`]'s.
unsafe fn back(r: *mut ngx_http_request_t) -> Option<(Str, Str)> {
    // SAFETY: as above
    unsafe {
        let args = str_of(&*(&raw const (*r).args));
        let mut why = None;
        let mut got = None;
        if plain_get(r) {
            let (ip, host) = owner(r);
            // The path has to be the one that was sent with the POST, byte for byte. What nginx knows of an address since it read it (is it
            // still the one that was sent, has it to be escaped on the way to the site) is in bits of the request that belong to the
            // address the GET came with: with another path a line end in it would reach the site as one.
            let raw = kept::raw_path(str_of(&*(&raw const (*r).unparsed_uri)));
            let path = str_of(&*(&raw const (*r).uri));
            for (at, id) in kept::tokens(args).take(4) {
                match locked(|s| s.take(at, &id, ip, host, crate::ask::ms(), |p| kept::raw_path(p.uri) == raw && p.path == path)) {
                    Some(Ok(b)) => {
                        got = Some(b);
                        break;
                    }
                    Some(Err(No::Address)) => why = Some(UNFIT),
                    _ => why = why.or(Some(NOT_THEIRS)),
                }
            }
        } else if kept::tokens(args).next().is_some() {
            why = Some(UNFIT);
        }
        let Some(got) = got else {
            if let Some(why) = why {
                count(why, 1);
            }
            return None;
        };
        let p = got.post();
        // all the memory first: from here on nothing fails, and no request is half the one and half the other
        let pool = (*r).pool;
        let uri = text(pool, p.uri)?;
        let ctype = text(pool, p.ctype)?;
        let len = text(pool, p.body.len().to_string().as_bytes())?;
        let buf = ngx_create_temp_buf(pool, p.body.len());
        let link = ngx_alloc_chain_link(pool);
        if buf.is_null() || link.is_null() {
            return None;
        }
        header(r, &raw mut (*r).headers_in.content_type, "Content-Type", "content-type", ctype)?;
        header(r, &raw mut (*r).headers_in.content_length, "Content-Length", "content-length", len)?;
        ptr::copy_nonoverlapping(p.body.as_ptr(), (*buf).pos, p.body.len());
        (*buf).last = (*buf).pos.add(p.body.len());
        ((*link).buf, (*link).next) = (buf, ptr::null_mut());
        let b = (*r).request_body;
        ((*b).bufs, (*b).buf) = (link, buf);
        (*r).headers_in.content_length_n = p.body.len() as _;
        (*r).method = NGX_HTTP_POST as usize;
        // (nginx has a blank behind it, as in the line that was sent)
        (*r).method_name = ngx_str_t { len: 4, data: c"POST ".as_ptr() as *mut u8 };
        // The address as it was sent: that is what goes to the origin, byte for byte.
        (*r).unparsed_uri = uri;
        let sent = str_of(&uri);
        let end = sent.iter().position(|&c| c == b'#').unwrap_or(sent.len());
        (*r).args = match sent[..end].iter().position(|&c| c == b'?') {
            Some(q) => ngx_str_t { len: end - q - 1, data: uri.data.add(q + 1) },
            None => ngx_str_t { len: 0, data: ptr::null_mut() },
        };
        count(BACK, 1);
        Some((Str { data: (*buf).pos, len: p.body.len() }, Str::of(sent)))
    }
}

#[derive(Clone, Copy)]
pub struct Settings {
    pub enabled: bool,
    longest: u64,
    ms: u64,
}

thread_local! {
    static SETTINGS: Cell<Option<Settings>> = const { Cell::new(None) };
}

/// See the module's text. In a worker's own thread.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_post_told_v1(enabled: c_int, longest: u64, secs: u64) {
    SETTINGS.set(Some(Settings { enabled: enabled != 0, longest, ms: secs.saturating_mul(1000).clamp(1, LONGEST_MS) }));
}

/// None: this worker was not told.
pub fn settings() -> Option<Settings> {
    SETTINGS.get()
}

/// Is this POST kept, as far as its head says, should it meet a challenge? Then its body has to be read.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn may_keep(r: *mut ngx_http_request_t) -> bool {
    let Some(set) = settings().filter(|s| s.enabled) else { return false };
    // SAFETY: as above; the request's own strings
    unsafe {
        let n = core::str::from_utf8(var(r, "content_length")).ok().and_then(|n| n.parse::<u64>().ok());
        (*r).method == NGX_HTTP_POST as usize && kept::type_is_kept(var(r, "content_type")) && n.is_some_and(|n| n > 0 && n <= set.longest)
    }
}

/// One that `cfm.lua` keeps and this cannot, whatever its body is: its type comes twice, or its address is no path.
///
/// # Safety
/// As [`may_keep`]'s.
pub unsafe fn is_odd(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        (*r).method == NGX_HTTP_POST as usize
            && settings().is_some_and(|s| s.enabled)
            && ((*r).headers_in.content_type.as_ref().is_some_and(|h| !h.next.is_null()) || !str_of(&(*r).unparsed_uri).starts_with(b"/"))
    }
}

/// Would this POST, its body read, be lost here if it were challenged now, where `cfm.lua` would keep it in its own memory?
///
/// # Safety
/// As [`may_keep`]'s.
pub unsafe fn would_lose(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        if !may_keep(r) {
            return false;
        }
        // (one that lies in a file `cfm.lua` does not keep either)
        let Some(body) = crate::body::memory(r) else { return false };
        let (ip, host) = owner(r);
        let p = Post { ip, host, uri: str_of(&(*r).unparsed_uri), path: str_of(&(*r).uri), ctype: var(r, "content_type"), body: &body };
        locked(|s| s.fits(&p, crate::ask::ms())) != Some(true)
    }
}

/// It is not needed after all: it is refused.
///
/// # Safety
/// As [`may_keep`]'s.
pub unsafe fn forget(r: *mut ngx_http_request_t, token: &str) {
    // SAFETY: as above
    let (ip, host) = unsafe { owner(r) };
    if let Some((at, id)) = kept::read_token(token.as_bytes()) {
        let _ = locked(|s| s.take(at, &id, ip, host, crate::ask::ms(), |_| true));
    }
}

/// [`cfm_post_keep_v1`] for cfm-edge itself: its token.
///
/// # Safety
/// `r` is live, its body read, in its worker's thread.
pub unsafe fn kept(r: *mut ngx_http_request_t) -> Option<String> {
    // SAFETY: as above
    catch_unwind(AssertUnwindSafe(|| unsafe { keep(r, false) })).unwrap_or_else(|_| {
        count(FAILED, 1);
        None
    })
}

/// It was kept before its visitor waited for something: now it is kept anew, for its whole time, and whether it is still there or not. Its token.
///
/// # Safety
/// As [`kept`]'s.
pub unsafe fn kept_anew(r: *mut ngx_http_request_t, token: &str) -> Option<String> {
    // SAFETY: as above
    catch_unwind(AssertUnwindSafe(|| unsafe {
        forget(r, token);
        keep(r, true)
    }))
    .unwrap_or_else(|_| {
        count(FAILED, 1);
        None
    })
}

/// [`cfm_post_back_v1`] for cfm-edge itself: is this GET now the POST that it came back for?
///
/// # Safety
/// As [`kept`]'s.
pub unsafe fn is_back(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    catch_unwind(AssertUnwindSafe(|| unsafe { back(r) })).unwrap_or_else(|_| {
        count(FAILED, 1);
        None
    })
    .is_some()
}

/// Does this query name one that cfm-edge kept?
pub fn names_one(args: &[u8]) -> bool {
    kept::tokens(args).next().is_some()
}

/// See the module's text.
///
/// # Safety
/// `r` is the request the caller runs for, its body read; `token` is writable for 38 bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_post_keep_v1(r: *mut c_void, token: *mut u8) -> c_int {
    if SHARED.load(Relaxed).is_null() || r.is_null() || token.is_null() {
        return -1;
    }
    // SAFETY: as above
    match catch_unwind(AssertUnwindSafe(|| unsafe { keep(r as *mut ngx_http_request_t, false) })) {
        Ok(Some(t)) if t.len() == kept::TOKEN => {
            // SAFETY: the caller's room
            unsafe { ptr::copy_nonoverlapping(t.as_ptr(), token, t.len()) };
            1
        }
        Ok(_) => 0,
        Err(_) => {
            count(FAILED, 1);
            0
        }
    }
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_post_keep_v1`]'s; `body` and `uri` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_post_back_v1(r: *mut c_void, body: *mut Str, uri: *mut Str) -> c_int {
    if SHARED.load(Relaxed).is_null() || r.is_null() || body.is_null() || uri.is_null() {
        return -1;
    }
    // SAFETY: as above
    match catch_unwind(AssertUnwindSafe(|| unsafe { back(r as *mut ngx_http_request_t) })) {
        Ok(Some((b, u))) => {
            // SAFETY: the caller's
            unsafe { (*body, *uri) = (b, u) };
            1
        }
        Ok(None) => 0,
        Err(_) => {
            count(FAILED, 1);
            0
        }
    }
}

/// See the module's text.
///
/// # Safety
/// As [`cfm_post_keep_v1`]'s; `token` and the `n` of `theirs` point to their bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_post_same_v1(r: *mut c_void, token: *const Str, theirs: *const Str, n: c_int) -> c_int {
    if SHARED.load(Relaxed).is_null() || r.is_null() || token.is_null() || theirs.is_null() || n != 4 {
        return -1;
    }
    let r = r as *mut ngx_http_request_t;
    // SAFETY: as above
    let same = catch_unwind(AssertUnwindSafe(|| unsafe {
        let t: [&[u8]; 4] = core::array::from_fn(|i| (*theirs.add(i)).get());
        let (ip, host) = owner(r);
        let got = kept::read_token((*token).get()).and_then(|(at, id)| locked(|s| s.take(at, &id, ip, host, crate::ask::ms(), |_| true))?.ok());
        let Some(b) = got else { return GONE };
        let p = b.post();
        let Some(i) = [p.uri, p.path, p.ctype, p.body].iter().zip(t).position(|(a, b)| **a != *b) else { return SAME };
        let differ = ["uri", "path", "type", "body"][i];
        // (never what is in it)
        ngx_log_error!(NGX_LOG_WARN, (*(*r).connection).log, "[cfm] post_differ in={}", differ);
        DIFFER
    }));
    let what = same.unwrap_or(FAILED);
    count(what, 1);
    c_int::from(what != SAME)
}

/// The part of the module's status.
pub fn status(o: &mut String) {
    // SAFETY: as `count`'s
    let Some(s) = (unsafe { SHARED.load(Relaxed).as_ref() }) else { return o.push_str(r#"{"state":"off"}"#) };
    let now = crate::ask::ms();
    let _ = write!(o, r#"{{"state":"on","waiting":{},"seconds":{},"blocks":{}"#, locked(|s| s.count(now)).unwrap_or(0), settings().map_or(KEPT_MS, |s| s.ms) / 1000, s.blocks);
    for (name, n) in COUNTS.iter().zip(&s.counts) {
        let _ = write!(o, r#","{name}":{}"#, n.load(Relaxed));
    }
    o.push('}');
}
