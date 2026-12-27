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

use core::ffi::{c_int, c_void};
use core::ptr;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use cfm_waf::rate::Rates;
use ngx::core::Status;
use ngx::ffi::{
    ngx_conf_t, ngx_current_msec, ngx_int_t, ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t,
};

const NO_STORE: c_int = -1;
const BAD_CALL: c_int = -2;
const NO_ROOM: c_int = -3;

const ENTRIES: usize = 65_536;
const NAME: &[u8] = b"cfm_waf_rates";
const MAGIC: u64 = 0x4346_4d52_4154_4531; // "CFMRATE1"

#[repr(C)]
pub struct Store {
    magic: u64,
    secret: [u64; 2],
    lost: AtomicU64,
    entries: *const AtomicU64,
}

/// This worker's, from its own cycle.
static STORE: AtomicPtr<Store> = AtomicPtr::new(ptr::null_mut());

/// The zone, for `cfm_waf_rules`; null: there is none.
///
/// # Safety
/// `cf` is the configuration being parsed.
pub unsafe fn add(cf: *mut ngx_conf_t) -> *mut ngx_shm_zone_t {
    let mut name = ngx_str_t { len: NAME.len(), data: NAME.as_ptr() as *mut u8 };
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
pub unsafe fn init_worker(zone: *mut ngx_shm_zone_t) {
    // SAFETY: as above
    let store = if zone.is_null() { ptr::null_mut() } else { unsafe { (*zone).data as *mut Store } };
    STORE.store(store, Ordering::Relaxed);
}

fn store() -> Option<&'static Store> {
    // SAFETY: the zone outlives the worker's cycle, and only its atomics change
    unsafe { STORE.load(Ordering::Relaxed).as_ref() }
}

/// How many counts were given up with their window still open, a flood's own most of all;
/// None: there is no store.
pub fn lost() -> Option<u64> {
    store().map(|s| s.lost.load(Ordering::Relaxed))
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
    let Some(s) = store() else {
        return NO_STORE;
    };
    if kind.is_null() || client.is_null() || client_len == 0 || window_ms == 0 {
        return BAD_CALL;
    }
    // SAFETY: the caller's bytes; the entries `init` made; nginx's clock, written by this
    // thread alone
    let (kind, client, entries, now) = unsafe {
        (
            core::slice::from_raw_parts(kind, kind_len),
            core::slice::from_raw_parts(client, client_len),
            core::slice::from_raw_parts(s.entries, ENTRIES),
            ptr::addr_of!(ngx_current_msec).read(),
        )
    };
    let rates = Rates { secret: s.secret, entries, lost: &s.lost };
    rates.count(rule, kind, client, now as u64, window_ms.into()).map_or(NO_ROOM, |n| n as c_int)
}
