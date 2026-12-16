//! `cfm_certs_shadow`: the native certificate store, phase 1 (shadow).
//!
//! What it does, and only this: with `cfm_certs_shadow <path>;` in the http
//! block, each worker looks at the cfm daemon's sslcollector snapshot
//! (`/var/lib/cfm/sslcollector/dump.json`, the file the edge Lua seeds its
//! own store from) every `interval`. When the file changed, ONE worker (a
//! try-lock in shared memory) reads it with `cfm_certs` (the Lua's
//! semantics), checks the result against its own index, and writes it as a
//! flat blob into the idle half of a shared-memory zone, then makes that half
//! the current one. Every worker then checks the current blob (its checksum,
//! and every name against the blob's own tables) and says so in the log.
//!
//! It serves nothing: no handshake, request or variable reads the store.
//! The Lua still decides every certificate. The point of phase 1 is to prove,
//! on a node, that the loader reads the same names and version as the Lua
//! (the `ingest` and `loaded` lines are compared on a canary) and that the
//! shared blob survives reloads, binary upgrades and worker restarts.
//! cfm-edge ROADMAP.md §4 holds the design and the phases.
//!
//! Never blocks a worker on another: every lock is a try-lock, held only by
//! the timer, and a holder that died (or held it 5 minutes) is taken over.
//! A busy lock means "next tick". Nothing here runs outside the timer.
//! Without the directive nothing is set up (no zone, no timer), and each
//! process says so at info.

use core::ffi::{c_char, c_void};
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::os::unix::fs::MetadataExt;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_command_t, ngx_conf_t, ngx_cycle_t,
    ngx_event_t, ngx_exiting, ngx_int_t, ngx_log_t, ngx_msec_t, ngx_parse_size, ngx_parse_time,
    ngx_pid, ngx_quit, ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_alloc, ngx_slab_pool_t,
    ngx_str_t, ngx_terminate, ngx_worker,
};
use ngx::ngx_log_error;

/// Default and bounds of `max=` (the size of ONE half of the zone).
const MAX_DEFAULT: usize = 96 << 20;
const MAX_MIN: usize = 1 << 20;
const MAX_MAX: usize = 1 << 30;
/// Default and bounds of `interval=`, in ms.
const INTERVAL_DEFAULT: ngx_msec_t = 10_000;
const INTERVAL_MIN: ngx_msec_t = 1_000;
/// A lock held this long is taken over (a load of the largest file the
/// reader takes is a few seconds).
const LOCK_STALE_SECS: u64 = 300;
/// A worker re-checks the current blob this often even when it did not
/// change, so a corruption of the zone is seen.
const RECHECK_SECS: u64 = 600;
/// A missing or unreadable file is logged again at most this often.
const STAT_LOG_SECS: u64 = 3600;
/// The largest file the reader takes: the parse refuses more anyway.
const INPUT_MAX: u64 = 512 << 20;

/// `cfm_certs_shadow`'s configuration, in the http block's main conf.
#[repr(C)]
pub struct MainConf {
    pub path: ngx_str_t,
    pub max: usize,
    pub interval: ngx_msec_t,
    pub zone: *mut ngx_shm_zone_t,
}

impl Default for MainConf {
    fn default() -> Self {
        MainConf {
            path: ngx_str_t {
                len: 0,
                data: ptr::null_mut(),
            },
            max: 0,
            interval: 0,
            zone: ptr::null_mut(),
        }
    }
}

const _: () = assert!(core::mem::align_of::<MainConf>() <= 8);

const NONE: u32 = u32::MAX;
const MAGIC: u64 = 0x4346_4d43_4552_5431; // "CFMCERT1"

/// The zone's header. Allocated once from the zone's slab pool, in the
/// master, when the zone is new; a reload with the same zone keeps it (and
/// the blob in it). `buf` and `max` never change after that; everything
/// else is an atomic.
#[repr(C)]
struct Header {
    magic: u64,
    max: usize,
    buf: [usize; 2],
    /// pid of the holder, 0 free
    lock: AtomicU64,
    /// unix time the lock was taken
    lock_at: AtomicU64,
    /// the half that is current, or NONE
    active: AtomicU32,
    generation: AtomicU64,
    len: [AtomicU64; 2],
    sum: [AtomicU64; 2],
    /// dev, ino, size, mtime s, mtime ns of the file the current blob came from
    loaded_id: [AtomicU64; 5],
    /// the same of the last file a load was tried on (taken or not): a file
    /// refused once is not read again until it changes
    tried_id: [AtomicU64; 5],
    loaded_at: AtomicU64,
}

const _: () = assert!(core::mem::align_of::<Header>() <= 8);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// FNV-1a, 64 bit: a cheap check that the blob a worker reads is the one the
/// loader wrote (not a security boundary: only cfm-edge's own processes can
/// write the zone).
fn fnv64(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn str_of(s: &ngx_str_t) -> &[u8] {
    if s.data.is_null() || s.len == 0 {
        return &[];
    }
    // SAFETY: an nginx string of the configuration, alive with the cycle
    unsafe { core::slice::from_raw_parts(s.data, s.len) }
}

/// `cfm_certs_shadow <path> [max=<size>] [interval=<time>];`
pub unsafe extern "C" fn directive(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: nginx calls a directive's handler with its configuration being
    // parsed and this module's main conf
    unsafe {
        let mcf = &mut *(conf as *mut MainConf);
        if !mcf.path.data.is_null() {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let args = (*cf).args;
        let n = (*args).nelts;
        let v = (*args).elts as *mut ngx_str_t;
        let path = *v.add(1);
        if str_of(&path).first() != Some(&b'/') {
            return c"needs an absolute path".as_ptr() as *mut c_char;
        }
        let mut max = MAX_DEFAULT;
        let mut interval = INTERVAL_DEFAULT;
        for i in 2..n {
            let a = *v.add(i);
            let s = str_of(&a);
            if let Some(rest) = s.strip_prefix(b"max=") {
                let mut x = ngx_str_t {
                    len: rest.len(),
                    data: rest.as_ptr() as *mut u8,
                };
                let sz = ngx_parse_size(&mut x);
                if sz < 0 || (sz as usize) < MAX_MIN || (sz as usize) > MAX_MAX {
                    return c"has an invalid max= (1m to 1g)".as_ptr() as *mut c_char;
                }
                max = sz as usize;
            } else if let Some(rest) = s.strip_prefix(b"interval=") {
                let mut x = ngx_str_t {
                    len: rest.len(),
                    data: rest.as_ptr() as *mut u8,
                };
                let ms = ngx_parse_time(&mut x, 0);
                if ms < 0 || (ms as ngx_msec_t) < INTERVAL_MIN {
                    return c"has an invalid interval= (1s or more)".as_ptr() as *mut c_char;
                }
                interval = ms as ngx_msec_t;
            } else {
                return c"has an unknown parameter".as_ptr() as *mut c_char;
            }
        }
        // two halves, the header, and the slab pool's own bookkeeping
        let size = 2 * max + max / 16 + (1 << 20);
        let mut name = ngx_str_t {
            len: b"cfm_certs_shadow".len(),
            data: b"cfm_certs_shadow".as_ptr() as *mut u8,
        };
        let zone = ngx_shared_memory_add(
            cf,
            &mut name,
            size,
            ptr::addr_of_mut!(crate::ngx_http_cfm_module) as *mut c_void,
        );
        if zone.is_null() {
            return c"could not add its shared memory zone".as_ptr() as *mut c_char;
        }
        if !(*zone).data.is_null() {
            return c"zone \"cfm_certs_shadow\" is already in use".as_ptr() as *mut c_char;
        }
        (*zone).init = Some(zone_init);
        (*zone).data = conf;
        mcf.path = path;
        mcf.max = max;
        mcf.interval = interval;
        mcf.zone = zone;
        ptr::null_mut()
    }
}

/// The zone's init, in the master. `data` is the previous zone's header when
/// a reload keeps the zone (same name and size): the blob in it stays.
unsafe extern "C" fn zone_init(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; its data is our MainConf until here
    unsafe {
        let mcf = &*((*zone).data as *const MainConf);
        if !data.is_null() {
            let h = &*(data as *const Header);
            if h.magic != MAGIC || h.max != mcf.max {
                return Status::NGX_ERROR.into();
            }
            (*zone).data = data;
            return Status::NGX_OK.into();
        }
        let sp = (*zone).shm.addr as *mut ngx_slab_pool_t;
        let h = ngx_slab_alloc(sp, core::mem::size_of::<Header>()) as *mut Header;
        let b0 = ngx_slab_alloc(sp, mcf.max) as usize;
        let b1 = ngx_slab_alloc(sp, mcf.max) as usize;
        if h.is_null() || b0 == 0 || b1 == 0 || !(h as usize).is_multiple_of(8) {
            return Status::NGX_ERROR.into();
        }
        ptr::write(
            h,
            Header {
                magic: MAGIC,
                max: mcf.max,
                buf: [b0, b1],
                lock: AtomicU64::new(0),
                lock_at: AtomicU64::new(0),
                active: AtomicU32::new(NONE),
                generation: AtomicU64::new(0),
                len: [AtomicU64::new(0), AtomicU64::new(0)],
                sum: [AtomicU64::new(0), AtomicU64::new(0)],
                loaded_id: Default::default(),
                tried_id: Default::default(),
                loaded_at: AtomicU64::new(0),
            },
        );
        (*zone).data = h as *mut c_void;
        Status::NGX_OK.into()
    }
}

/// What the timer needs, per process. A worker is one thread.
struct Worker {
    ev: ngx_event_t,
    path: String,
    interval: ngx_msec_t,
    header: *const Header,
    checked_gen: u64,
    checked_at: u64,
    stat_err: Option<(String, u64)>,
}

static mut WORKER: *mut Worker = ptr::null_mut();

/// Called from the module's init_process in a worker (or a single process).
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, mcf: &MainConf) {
    // SAFETY: a new worker with its live cycle; the zone was initialised by
    // the master before the fork
    unsafe {
        let log = (*cycle).log;
        if mcf.zone.is_null() || (*mcf.zone).data.is_null() {
            return;
        }
        let path = String::from_utf8_lossy(str_of(&mcf.path)).into_owned();
        let w = Box::new(Worker {
            ev: core::mem::zeroed(),
            path,
            interval: mcf.interval,
            header: (*mcf.zone).data as *const Header,
            checked_gen: 0,
            checked_at: 0,
            stat_err: None,
        });
        let w = Box::into_raw(w);
        WORKER = w;
        (*w).ev.handler = Some(tick);
        (*w).ev.data = w as *mut c_void;
        (*w).ev.log = log;
        // a pending tick never keeps a worker that is shutting down alive
        (*w).ev.set_cancelable(1);
        // spread the workers over the interval
        let first = 1000 + (ngx_worker as ngx_msec_t % 8) * ((*w).interval / 8);
        ngx_add_timer(ptr::addr_of_mut!((*w).ev), first);
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: watching {} every {}ms (shadow: serves nothing)",
            (*w).path,
            (*w).interval
        );
    }
}

unsafe extern "C" fn tick(ev: *mut ngx_event_t) {
    // SAFETY: our event, its data our Worker, in the worker's own thread
    unsafe {
        let w = &mut *((*ev).data as *mut Worker);
        if ngx_exiting != 0 || ngx_quit != 0 || ngx_terminate != 0 {
            return;
        }
        let log = (*ev).log;
        let h = &*w.header;
        run(w, h, log);
        ngx_add_timer(ev, w.interval);
    }
}

fn file_id(m: &std::fs::Metadata) -> [u64; 5] {
    [
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime() as u64,
        m.mtime_nsec() as u64,
    ]
}

fn read_id(a: &[AtomicU64; 5]) -> [u64; 5] {
    core::array::from_fn(|i| a[i].load(Ordering::Acquire))
}

fn write_id(a: &[AtomicU64; 5], v: [u64; 5]) {
    for (x, y) in a.iter().zip(v) {
        x.store(y, Ordering::Release);
    }
}

/// The try-lock. Taken over from a holder that is gone or held it too long.
fn try_lock(h: &Header, log: *mut ngx_log_t) -> bool {
    // SAFETY: nginx's pid of this process
    let me = unsafe { ngx_pid } as u64;
    let now = now_secs();
    let take = |from: u64| {
        if h.lock
            .compare_exchange(from, me, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            h.lock_at.store(now, Ordering::Release);
            true
        } else {
            false
        }
    };
    if take(0) {
        return true;
    }
    let holder = h.lock.load(Ordering::Acquire);
    if holder == 0 || holder == me {
        // free again, or ours from a tick that ended without releasing it
        // (it cannot: every path releases; taken over all the same)
        return take(holder);
    }
    let gone = !std::path::Path::new(&format!("/proc/{holder}")).exists();
    let stale = now.saturating_sub(h.lock_at.load(Ordering::Acquire)) > LOCK_STALE_SECS;
    if (gone || stale) && take(holder) {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: took over the lock from pid {} ({})",
            holder,
            if gone { "gone" } else { "held over 300s" }
        );
        return true;
    }
    false
}

fn unlock(h: &Header) {
    // SAFETY: nginx's pid of this process
    let me = unsafe { ngx_pid } as u64;
    let _ = h
        .lock
        .compare_exchange(me, 0, Ordering::AcqRel, Ordering::Acquire);
}

fn run(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    let now = now_secs();
    match std::fs::metadata(&w.path) {
        Err(e) => {
            let msg = e.to_string();
            let again = match &w.stat_err {
                Some((m, at)) => *m != msg || now.saturating_sub(*at) >= STAT_LOG_SECS,
                None => true,
            };
            if again {
                ngx_log_error!(
                    NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_certs_shadow: cannot read {}: {} (kept what is loaded)",
                    w.path,
                    msg
                );
                w.stat_err = Some((msg, now));
            }
        }
        Ok(m) => {
            w.stat_err = None;
            let id = file_id(&m);
            if id != read_id(&h.tried_id) && try_lock(h, log) {
                // another worker may have just loaded it
                if id != read_id(&h.tried_id) {
                    write_id(&h.tried_id, id);
                    load(w, h, log, id, m.len());
                }
                unlock(h);
            }
        }
    }
    let generation = h.generation.load(Ordering::Acquire);
    if generation != 0
        && (generation != w.checked_gen || now.saturating_sub(w.checked_at) >= RECHECK_SECS)
        && try_lock(h, log)
    {
        verify(w, h, log);
        unlock(h);
    }
}

/// Reads, checks and publishes one file. Under the lock.
fn load(w: &Worker, h: &Header, log: *mut ngx_log_t, id: [u64; 5], size: u64) {
    let t = Instant::now();
    if size > INPUT_MAX {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: refused {}: {} bytes, over {} (kept what is loaded)",
            w.path,
            size,
            INPUT_MAX
        );
        return;
    }
    let bytes = match std::fs::read(&w.path) {
        Ok(b) => b,
        Err(e) => {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: cannot read {}: {} (kept what is loaded)",
                w.path,
                e
            );
            return;
        }
    };
    let (dump, ix, st, blob) = match cfm_certs::load(&bytes, cfm_certs::Limits::default()) {
        Ok(x) => x,
        Err(e) => {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: refused {}: {} (kept what is loaded)",
                w.path,
                e
            );
            return;
        }
    };
    let active = h.active.load(Ordering::Acquire);
    let ver = String::from_utf8_lossy(dump.version.as_bytes()).into_owned();
    if !dump.complete && active != NONE {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} complete=0: kept what is loaded",
            ver
        );
        return;
    }
    let bad = match cfm_certs::self_check(&ix, &blob) {
        Ok(n) => n,
        Err(_) => usize::MAX,
    };
    if bad != 0 {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} refused: the blob does not answer as the index ({} mismatches)",
            ver,
            bad
        );
        return;
    }
    if blob.len() > h.max {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} refused: {} bytes, over max={} (raise max=)",
            ver,
            blob.len(),
            h.max
        );
        return;
    }
    let target: usize = if active == 0 { 1 } else { 0 };
    // SAFETY: the idle half, h.max bytes from the zone's slab pool; no
    // process reads it (readers hold the lock, which this process holds)
    unsafe {
        ptr::copy_nonoverlapping(blob.as_ptr(), h.buf[target] as *mut u8, blob.len());
    }
    h.len[target].store(blob.len() as u64, Ordering::Release);
    h.sum[target].store(fnv64(&blob), Ordering::Release);
    h.active.store(target as u32, Ordering::Release);
    let generation = h.generation.fetch_add(1, Ordering::AcqRel) + 1;
    write_id(&h.loaded_id, id);
    h.loaded_at.store(now_secs(), Ordering::Release);
    // the same words as the Lua's "[sslcollector] ingest" line, to compare
    ngx_log_error!(
        NGX_LOG_WARN,
        log,
        "ngx_cfm: cfm_certs_shadow: loaded ver={} complete={} exact={} wild={} ok={} fail={} pairs={} bytes={} gen={} ms={}",
        ver,
        u8::from(dump.complete),
        ix.exact.len(),
        ix.wild.len(),
        st.ok,
        st.fail,
        cfm_certs::BlobView::open(&blob).map_or(0, |v| v.n_pairs()),
        blob.len(),
        generation,
        t.elapsed().as_millis()
    );
}

/// Checks the current blob as this worker sees it. Under the lock.
fn verify(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    let t = Instant::now();
    let generation = h.generation.load(Ordering::Acquire);
    let active = h.active.load(Ordering::Acquire);
    w.checked_gen = generation;
    w.checked_at = now_secs();
    if active > 1 {
        return;
    }
    let a = active as usize;
    let len = h.len[a].load(Ordering::Acquire) as usize;
    if len > h.max {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: gen={} bad length {}",
            generation,
            len
        );
        return;
    }
    // SAFETY: the current half, written before `active` named it; nobody
    // writes it while this process holds the lock
    let b = unsafe { core::slice::from_raw_parts(h.buf[a] as *const u8, len) };
    let sum_ok = fnv64(b) == h.sum[a].load(Ordering::Acquire);
    let (ok, detail) = match cfm_certs::BlobView::open(b) {
        Err(e) => (false, format!("open: {e:?}")),
        Ok(v) => {
            let mut bad = 0usize;
            let mut probe = Vec::new();
            for (wild, name, pair) in v.names() {
                let got = if wild {
                    probe.clear();
                    probe.extend_from_slice(b"cfm-certs-probe.");
                    probe.extend_from_slice(name);
                    v.lookup_id(&probe)
                } else {
                    v.lookup_id(name)
                };
                // a wildcard probe may meet an exact entry of that very name;
                // only a miss is wrong there
                if (!wild && got != Some(pair)) || (wild && got.is_none()) {
                    bad += 1;
                }
            }
            (
                bad == 0,
                format!(
                    "ver={} exact={} wild={} pairs={} bad={}",
                    String::from_utf8_lossy(v.version()),
                    v.n_exact(),
                    v.n_wild(),
                    v.n_pairs(),
                    bad
                ),
            )
        }
    };
    if ok && sum_ok {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: worker {} checked gen={} {} bytes={} us={}",
            // SAFETY: nginx's worker number
            unsafe { ngx_worker },
            generation,
            detail,
            len,
            t.elapsed().as_micros()
        );
    } else {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: worker {} check FAILED gen={} sum={} {}",
            // SAFETY: nginx's worker number
            unsafe { ngx_worker },
            generation,
            if sum_ok { "ok" } else { "bad" },
            detail
        );
    }
}

/// For init_process's "nothing set up" line.
pub fn configured(mcf: Option<&MainConf>) -> bool {
    mcf.is_some_and(|m| !m.zone.is_null())
}
