//! `cfm_waf_rate_v1`: counts what a client does in a window, for the native WAF's rules that
//! count (501, 502 and 512; NATIVE-WAF-REQUEST.md section 4). `cfm_waf_request_v1` says that
//! a request counts and as what; how long a window is and how many are too many stays with
//! CFM's Lua, which calls this. It decides nothing.
//!
//! ```c
//! int cfm_waf_rate_v1(uint32_t rule, const unsigned char *kind, size_t kind_len,
//!                     const unsigned char *client, size_t client_len, uint32_t window_ms);
//! ```
//!
//! How many there were of `client` (its address, or the network it counts as) for this rule
//! and kind since its window opened, this one included, 4095 at most. Less than 1: not
//! counted. -1 there is no store (no `cfm_waf_rules`, or no worker), -2 not a call this
//! engine knows, -3 there was no room.
//!
//! The counts (`cfm_waf::rate`) are in shared memory that `cfm_waf_rules` creates, one for all
//! workers: 576 KB, 512 of them entries, whatever is asked of it. A reload keeps them; a
//! restart and a hot upgrade begin anew. A store that cannot be made in it is none, and nothing
//! is counted; only a machine without the memory itself fails the configuration, as for any zone.
//!
//! `cfm_throttle on;` (http block, off by default) makes a second store of the same size, for CFM's
//! traffic rules and user-agent emergency rules that throttle, so that neither pushes out the
//! other's counts:
//!
//! ```c
//! int cfm_throttle_v1(const unsigned char *what, size_t what_len,
//!                     const unsigned char *who, size_t who_len, uint32_t limit, uint32_t window_ms);
//! ```
//!
//! One more request of `who` (a client's key, or nothing: one budget for all) for `what` (the rule, the host).
//! 0 it may pass, `limit` a window have not; more, the seconds until its window is over. Less than 0,
//! not counted, as above: the caller lets it pass.
//!
//! A third, `cfm_waf_rules`'s too, has what the daemon was told of a client's hits lately, by cfm-edge itself (hit.rs) and by CFM's Lua: one
//! for both, or a client whose requests go both ways would be told of twice:
//!
//! ```c
//! int cfm_waf_push_v1(const unsigned char *key, size_t len, uint32_t secs);
//! ```
//!
//! 1, `key` was not told in the last `secs` seconds (a day at the most), and is now; 0, it was. Less than 0: not known, as above.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use cfm_waf::rate::Rates;
use ngx::core::Status;
use ngx::ffi::{
    ngx_command_t, ngx_conf_t, ngx_current_msec, ngx_int_t, ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t,
};

const NO_STORE: c_int = -1;
const BAD_CALL: c_int = -2;
const NO_ROOM: c_int = -3;

const ENTRIES: usize = 65_536;
const MAGIC: u64 = 0x4346_4d52_4154_4531; // "CFMRATE1"

#[repr(C)]
pub struct Store {
    magic: u64,
    secret: [u64; 2],
    lost: AtomicU64,
    entries: *const AtomicU64,
}

/// A store of this worker's, from its own cycle, and its zone's name.
pub struct Counts(AtomicPtr<Store>, &'static [u8]);

/// `cfm_waf_rules`'s.
pub static WAF: Counts = Counts(AtomicPtr::new(ptr::null_mut()), b"cfm_waf_rates");
/// `cfm_throttle`'s.
pub static THROTTLE: Counts = Counts(AtomicPtr::new(ptr::null_mut()), b"cfm_throttle");

/// What the daemon was told of hits.
pub static PUSHED: Counts = Counts(AtomicPtr::new(ptr::null_mut()), b"cfm_waf_pushed");

/// `cfm_throttle on|off;`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above; NGX_CONF_FLAG: one argument
    unsafe {
        let mcf = &mut *(conf as *mut crate::certs::MainConf);
        if mcf.throttle_set {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        mcf.throttle_set = true;
        let args = core::slice::from_raw_parts((*(*cf).args).elts as *const ngx_str_t, (*(*cf).args).nelts);
        match args.get(1).map(|a| crate::shared::str_of(a)) {
            Some(b"on") => {
                mcf.throttle = add(cf, &THROTTLE);
                if mcf.throttle.is_null() { c"has no memory".as_ptr() as *mut c_char } else { ptr::null_mut() }
            }
            Some(b"off") => ptr::null_mut(),
            _ => c"takes on or off".as_ptr() as *mut c_char,
        }
    }
}

/// The zone of `of`; null: there is none.
///
/// # Safety
/// `cf` is the configuration being parsed.
pub unsafe fn add(cf: *mut ngx_conf_t, of: &Counts) -> *mut ngx_shm_zone_t {
    let mut name = ngx_str_t { len: of.1.len(), data: of.1.as_ptr() as *mut u8 };
    // SAFETY: as above; the name is static. An eighth more for the pool's own pages
    unsafe {
        let size = ENTRIES * size_of::<AtomicU64>() / 8 * 9;
        let zone = ngx_shared_memory_add(cf, &mut name, size, ptr::addr_of_mut!(crate::ngx_http_cfm_module) as *mut c_void);
        if !zone.is_null() {
            (*zone).init = Some(init);
        }
        zone
    }
}

/// In the master; `data` is the store when a reload keeps the zone. It never fails.
unsafe extern "C" fn init(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        if !data.is_null() && (*(data as *const Store)).magic == MAGIC {
            (*zone).data = data;
            return Status::NGX_OK.into();
        }
        (*zone).data = ptr::null_mut();
        let pool = (*zone).shm.addr as *mut ngx_slab_pool_t;
        let store = ngx_slab_calloc(pool, size_of::<Store>()) as *mut Store;
        let entries = ngx_slab_calloc(pool, ENTRIES * size_of::<AtomicU64>()) as *const AtomicU64;
        if !store.is_null() && !entries.is_null() && store.is_aligned() && entries.is_aligned() {
            // each with keys of its own, from the system
            let secret = [(); 2].map(|()| RandomState::new().hash_one(MAGIC));
            ptr::write(store, Store { magic: MAGIC, secret, lost: AtomicU64::new(0), entries });
            (*zone).data = store as *mut c_void;
        }
        Status::NGX_OK.into()
    }
}

/// In a worker: its cycle's store.
///
/// # Safety
/// `zone` is null or the zone of the worker's own cycle.
pub unsafe fn init_worker(zone: *mut ngx_shm_zone_t, of: &Counts) {
    // SAFETY: as above
    let store = if zone.is_null() { ptr::null_mut() } else { unsafe { (*zone).data as *mut Store } };
    of.0.store(store, Ordering::Relaxed);
}

impl Counts {
    fn store(&self) -> Option<&'static Store> {
        // SAFETY: the zone outlives the worker's cycle, and only its atomics change
        unsafe { self.0.load(Ordering::Relaxed).as_ref() }
    }

    /// How many counts were given up with their window still open, a flood's own most of all;
    /// None: there is no store.
    pub fn lost(&self) -> Option<u64> {
        self.store().map(|s| s.lost.load(Ordering::Relaxed))
    }
}

impl Store {
    /// Its counts, and nginx's clock.
    ///
    /// # Safety
    /// In a worker's own thread.
    unsafe fn rates(&self) -> (Rates<'_>, u64) {
        // SAFETY: the entries `init` made; nginx's clock, written by this thread alone
        let (entries, now) = unsafe {
            (core::slice::from_raw_parts(self.entries, ENTRIES), ptr::addr_of!(ngx_current_msec).read())
        };
        (Rates { secret: self.secret, entries, lost: &self.lost }, now as u64)
    }
}

/// See the module's text.
///
/// # Safety
/// `kind` and `client` point to their bytes. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_rate_v1(
    rule: u32,
    kind: *const u8,
    kind_len: usize,
    client: *const u8,
    client_len: usize,
    window_ms: u32,
) -> c_int {
    let Some(s) = WAF.store() else {
        return NO_STORE;
    };
    if kind.is_null() || client.is_null() || client_len == 0 || window_ms == 0 {
        return BAD_CALL;
    }
    // SAFETY: the caller's bytes; this thread's worker
    let (kind, client, (rates, now)) =
        unsafe { (core::slice::from_raw_parts(kind, kind_len), core::slice::from_raw_parts(client, client_len), s.rates()) };
    rates.count(rule, kind, client, now, window_ms.into()).map_or(NO_ROOM, |n| n as c_int)
}

/// See the module's text.
///
/// # Safety
/// `what` and `who` point to their bytes, or are null with a length of 0. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_throttle_v1(
    what: *const u8,
    what_len: usize,
    who: *const u8,
    who_len: usize,
    limit: u32,
    window_ms: u32,
) -> c_int {
    let Some(s) = THROTTLE.store() else {
        return NO_STORE;
    };
    if what.is_null() || what_len == 0 || (who.is_null() && who_len != 0) || window_ms == 0 {
        return BAD_CALL;
    }
    // SAFETY: the caller's bytes; this thread's worker
    let (what, who, (rates, now)) = unsafe {
        let who: &[u8] = if who.is_null() { &[] } else { core::slice::from_raw_parts(who, who_len) };
        (core::slice::from_raw_parts(what, what_len), who, s.rates())
    };
    rates.throttle(what, who, limit, now, window_ms.into()).map_or(NO_ROOM, |n| n as c_int)
}

/// See the module's text.
///
/// # Safety
/// `key` points to its bytes. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_push_v1(key: *const u8, len: usize, secs: u32) -> c_int {
    if key.is_null() || len == 0 {
        return BAD_CALL;
    }
    // SAFETY: as above
    unsafe { first(core::slice::from_raw_parts(key, len), secs) }
}

/// The same for cfm-edge itself.
///
/// # Safety
/// In a worker's own thread.
pub unsafe fn first(key: &[u8], secs: u32) -> c_int {
    let Some(s) = PUSHED.store() else {
        return NO_STORE;
    };
    if secs == 0 {
        return BAD_CALL;
    }
    // SAFETY: this thread's worker
    let (rates, now) = unsafe { s.rates() };
    rates.throttle(key, b"", 1, now, u64::from(secs) * 1000).map_or(NO_ROOM, |left| (left == 0).into())
}
