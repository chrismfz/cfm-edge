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
//! shared blob survives reloads (same `max=`) and worker restarts. A binary
//! upgrade starts a new master with a new zone: it loads the file again,
//! and both zones exist until the old master quits.
//!
//! Workers only: with `master_process off` a reload would leave the timer on
//! the old cycle's zone and log, so a single process sets nothing up.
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
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::Instant;

use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_command_t, ngx_conf_t,
    ngx_current_msec, ngx_cycle_t, ngx_event_t, ngx_exiting, ngx_int_t, ngx_log_t, ngx_msec_t,
    ngx_parse_size, ngx_parse_time, ngx_pid, ngx_quit, ngx_shared_memory_add, ngx_shm_zone_t,
    ngx_slab_alloc, ngx_slab_pool_t, ngx_str_t, ngx_terminate, ngx_worker,
};
use ngx::ngx_log_error;

/// Default and bounds of `max=` (the size of ONE half of the zone).
const MAX_DEFAULT: usize = 96 << 20;
const MAX_MIN: usize = 1 << 20;
const MAX_MAX: usize = 1 << 30;
/// Default and bounds of `interval=`, in ms.
const INTERVAL_DEFAULT: ngx_msec_t = 10_000;
const INTERVAL_MIN: ngx_msec_t = 1_000;
/// A lock a LIVE process holds this long is reported (never taken over: a
/// holder that wakes up would write the zone with another; a holder that is
/// gone is taken over at once).
const LOCK_STALE_SECS: u64 = 300;
/// A worker re-checks the current blob this often even when it did not
/// change, so a corruption of the zone is seen.
const RECHECK_SECS: u64 = 600;
/// A missing or unreadable file is logged again at most this often.
const STAT_LOG_SECS: u64 = 3600;
/// The largest file the reader takes: the parse refuses more anyway. Also
/// at most INPUT_PER_MAX times `max=` (a JSON is ~8 times its blob on the
/// fleet: earth, 60 MB for 7.9 MB of PEM), so a file that cannot fit is
/// refused before it is read.
const INPUT_MAX: u64 = 512 << 20;
const INPUT_PER_MAX: u64 = 8;

// open(2) flags std has no name for. A FIFO or a symlink in the snapshot's
// directory (group-writable by the edge's own user) must neither block the
// worker nor be followed: the daemon opens it the same way (cfm
// internal/sslcollector snapshot.go, openSnapshotFile).
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
const O_NONBLOCK: i32 = 0o4000;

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
/// the blob in it). `buf` and `max` are written there and never change; a
/// worker does not follow them: it takes the halves from its own mapping
/// (`Worker::buf`) and checks they agree. Everything else is an atomic.
#[repr(C)]
struct Header {
    magic: u64,
    max: usize,
    buf: [usize; 2],
    /// the holder: its pid in the high 32 bits, the system's monotonic
    /// seconds when it took the lock in the low 32; 0 free. One word, so a
    /// taker never pairs a holder with another holder's time.
    lock: AtomicU64,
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
    /// FNV-1a of the last file loaded: the same content under a new name or
    /// mtime (a touch) is not parsed again
    input_sum: AtomicU64,
}

const _: () = assert!(core::mem::align_of::<Header>() <= 8);

/// The system's monotonic clock in seconds (nginx's cached
/// CLOCK_MONOTONIC: the same in every process, never stepped).
fn mono_secs() -> u64 {
    // SAFETY: nginx's cached time, updated by this process's event loop
    (unsafe { ngx_current_msec } as u64) / 1000
}

/// FNV-1a, 64 bit: a cheap check that the blob a worker reads is the one the
/// loader wrote, and that a file's content did not change (not a security
/// boundary: only cfm-edge's own processes can write the zone).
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

/// A value from the dump, for a log line: printable ASCII only, at most 128
/// bytes (a version could hold a newline and forge a line).
fn safe(b: &[u8]) -> String {
    let mut s: String = b.escape_ascii().to_string();
    if s.len() > 128 {
        s.truncate(128);
        s.push_str("...");
    }
    s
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
                active: AtomicU32::new(NONE),
                generation: AtomicU64::new(0),
                len: [AtomicU64::new(0), AtomicU64::new(0)],
                sum: [AtomicU64::new(0), AtomicU64::new(0)],
                loaded_id: Default::default(),
                tried_id: Default::default(),
                input_sum: AtomicU64::new(0),
            },
        );
        (*zone).data = h as *mut c_void;
        Status::NGX_OK.into()
    }
}

/// What the timer needs, per process. A worker is one thread.
struct Worker {
    ev: ngx_event_t,
    path: PathBuf,
    /// the path for log lines
    shown: String,
    interval: ngx_msec_t,
    header: *const Header,
    /// the two halves and their size, from this process's own mapping
    buf: [usize; 2],
    max: usize,
    checked_gen: u64,
    checked_at: u64,
    stat_err: Option<(String, u64)>,
    /// the last read error (an I/O error is retried every tick, said hourly)
    read_err: Option<(String, u64)>,
    /// a live holder already reported as holding the lock too long
    told_stale: u64,
}

static mut WORKER: *mut Worker = ptr::null_mut();

/// Called from the module's init_process in a worker.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, mcf: &MainConf) {
    // SAFETY: a new worker with its live cycle; the zone was initialised by
    // the master before the fork
    unsafe {
        let log = (*cycle).log;
        if mcf.zone.is_null() || (*mcf.zone).data.is_null() {
            return;
        }
        let zone = &*mcf.zone;
        let h = &*(zone.data as *const Header);
        // the halves must lie inside this mapping and be the size the
        // configuration says: a header that disagrees is never followed
        let lo = zone.shm.addr as usize;
        let hi = lo + zone.shm.size;
        let inside = |b: usize| b >= lo && b.checked_add(mcf.max).is_some_and(|e| e <= hi);
        if h.magic != MAGIC || h.max != mcf.max || !inside(h.buf[0]) || !inside(h.buf[1]) {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: the zone's header does not match the configuration: not started"
            );
            return;
        }
        let raw = str_of(&mcf.path);
        let w = Box::new(Worker {
            ev: core::mem::zeroed(),
            path: PathBuf::from(OsStr::from_bytes(raw)),
            shown: safe(raw),
            interval: mcf.interval,
            header: h,
            buf: h.buf,
            max: mcf.max,
            checked_gen: 0,
            checked_at: 0,
            stat_err: None,
            read_err: None,
            told_stale: 0,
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
            (*w).shown,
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

/// The try-lock: Some(the word this process holds it with), or None. Never
/// waits. A holder that is gone is taken over; a live one never is (it
/// would wake up and write the zone next to the new holder), only reported
/// once it held it LOCK_STALE_SECS.
fn try_lock(w: &mut Worker, h: &Header, log: *mut ngx_log_t) -> Option<u64> {
    // SAFETY: nginx's pid of this process
    let me = u64::from(unsafe { ngx_pid } as u32);
    let now = mono_secs();
    let mine = (me << 32) | (now & 0xffff_ffff);
    let take = |from: u64| {
        h.lock
            .compare_exchange(from, mine, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    };
    if take(0) {
        return Some(mine);
    }
    let held = h.lock.load(Ordering::Acquire);
    let holder = held >> 32;
    if held == 0 || holder == me {
        // free again, or ours from a tick that ended without releasing it
        // (it cannot: every path releases)
        return take(held).then_some(mine);
    }
    if !std::path::Path::new(&format!("/proc/{holder}")).exists() {
        if take(held) {
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: took over the lock from pid {} (gone)",
                holder
            );
            return Some(mine);
        }
        return None;
    }
    let age = (now & 0xffff_ffff).wrapping_sub(held & 0xffff_ffff) & 0xffff_ffff;
    if age > LOCK_STALE_SECS && w.told_stale != held {
        w.told_stale = held;
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: pid {} has held the lock {}s: nothing loads until it lets go",
            holder,
            age
        );
    }
    None
}

/// Whether this process still holds the lock with `mine`: checked before
/// every write to the zone, so a holder that was taken over writes nothing.
fn still_mine(h: &Header, mine: u64) -> bool {
    h.lock.load(Ordering::Acquire) == mine
}

fn unlock(h: &Header, mine: u64) {
    let _ = h
        .lock
        .compare_exchange(mine, 0, Ordering::AcqRel, Ordering::Acquire);
}

fn run(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    let now = mono_secs();
    // lstat: a symlink is a change like any other, and is refused at open
    match std::fs::symlink_metadata(&w.path) {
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
                    w.shown,
                    msg
                );
                w.stat_err = Some((msg, now));
            }
        }
        Ok(m) => {
            w.stat_err = None;
            let id = file_id(&m);
            if id != read_id(&h.tried_id)
                && let Some(mine) = try_lock(w, h, log)
            {
                // another worker may have just loaded it
                if id != read_id(&h.tried_id) {
                    load(w, h, log, mine, id);
                }
                unlock(h, mine);
            }
        }
    }
    let generation = h.generation.load(Ordering::Acquire);
    if generation != 0
        && (generation != w.checked_gen || now.saturating_sub(w.checked_at) >= RECHECK_SECS)
        && let Some(mine) = try_lock(w, h, log)
    {
        verify(w, h, log);
        unlock(h, mine);
    }
}

/// Opens the file without following a symlink or blocking on a FIFO, and
/// reads it if it is a regular file of at most `limit` bytes. Its identity
/// comes from the open file, so it is the file that was read.
/// Why a file was not read: `Refused` is about the file itself (marked
/// tried, not read again until it changes); `Io` may pass (a permission
/// fixed, a descriptor free again) and is tried again next tick.
enum ReadErr {
    Refused(String),
    Io(String),
}

fn read_file(w: &Worker, limit: u64) -> Result<([u64; 5], Vec<u8>), ReadErr> {
    // ELOOP: the path is a symlink (O_NOFOLLOW)
    const ELOOP: i32 = 40;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&w.path)
        .map_err(|e| {
            if e.raw_os_error() == Some(ELOOP) {
                ReadErr::Refused("a symlink".into())
            } else {
                ReadErr::Io(e.to_string())
            }
        })?;
    let m = f.metadata().map_err(|e| ReadErr::Io(e.to_string()))?;
    if !m.is_file() {
        return Err(ReadErr::Refused("not a regular file".into()));
    }
    if m.len() > limit {
        return Err(ReadErr::Refused(format!(
            "{} bytes, over {}",
            m.len(),
            limit
        )));
    }
    let mut bytes = Vec::with_capacity(m.len() as usize);
    (&mut f)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ReadErr::Io(e.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(ReadErr::Refused(format!(
            "grew past {} bytes while read",
            limit
        )));
    }
    Ok((file_id(&m), bytes))
}

/// Reads, checks and publishes one file. Under the lock (`mine`). `seen`
/// is the file as stat saw it: marked tried once the file itself decided
/// (taken or refused), never on an I/O error.
fn load(w: &mut Worker, h: &Header, log: *mut ngx_log_t, mine: u64, seen: [u64; 5]) {
    let t = Instant::now();
    let limit = INPUT_MAX.min(INPUT_PER_MAX * w.max as u64);
    let (id, bytes) = match read_file(w, limit) {
        Ok(x) => {
            w.read_err = None;
            x
        }
        Err(ReadErr::Refused(e)) => {
            write_id(&h.tried_id, seen);
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: refused {}: {} (kept what is loaded)",
                w.shown,
                e
            );
            return;
        }
        Err(ReadErr::Io(e)) => {
            let now = mono_secs();
            let again = match &w.read_err {
                Some((m, at)) => *m != e || now.saturating_sub(*at) >= STAT_LOG_SECS,
                None => true,
            };
            if again {
                ngx_log_error!(
                    NGX_LOG_ERR,
                    log,
                    "ngx_cfm: cfm_certs_shadow: cannot read {}: {} (kept what is loaded; tried again each tick)",
                    w.shown,
                    e
                );
                w.read_err = Some((e, now));
            }
            return;
        }
    };
    // from here on the file decides: whatever happens, it is not read
    // again until it changes
    write_id(&h.tried_id, seen);
    let input_sum = fnv64(&bytes);
    if h.active.load(Ordering::Acquire) != NONE && input_sum == h.input_sum.load(Ordering::Acquire)
    {
        write_id(&h.loaded_id, id);
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: {} changed name or time, not content: kept",
            w.shown
        );
        return;
    }
    let (dump, ix, st, blob) = match cfm_certs::load(&bytes, cfm_certs::Limits::default()) {
        Ok(x) => x,
        Err(e) => {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: refused {}: {} (kept what is loaded)",
                w.shown,
                e
            );
            return;
        }
    };
    drop(bytes);
    let active = h.active.load(Ordering::Acquire);
    let ver = safe(dump.version.as_bytes());
    if st.ok == 0 && active != NONE {
        // the Lua changes nothing when no entry is stored (mode=none)
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} holds no usable entry (fail={}): kept what is loaded",
            ver,
            st.fail
        );
        return;
    }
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
    if blob.len() > w.max {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} refused: {} bytes, over max={} (raise max=)",
            ver,
            blob.len(),
            w.max
        );
        return;
    }
    let target: usize = if active == 0 { 1 } else { 0 };
    if !still_mine(h, mine) {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} not written: the lock was taken over",
            ver
        );
        return;
    }
    // SAFETY: the idle half, w.max bytes of this process's mapping of the
    // zone; no process reads it (readers hold the lock, which this process
    // holds). The rest of the half, up to what the last blob there used, is
    // zeroed: no old key stays behind it.
    unsafe {
        let dst = w.buf[target] as *mut u8;
        ptr::copy_nonoverlapping(blob.as_ptr(), dst, blob.len());
        let prev = (h.len[target].load(Ordering::Acquire) as usize).min(w.max);
        if prev > blob.len() {
            ptr::write_bytes(dst.add(blob.len()), 0, prev - blob.len());
        }
    }
    h.len[target].store(blob.len() as u64, Ordering::Release);
    h.sum[target].store(fnv64(&blob), Ordering::Release);
    if !still_mine(h, mine) {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} not published: the lock was taken over",
            ver
        );
        return;
    }
    h.active.store(target as u32, Ordering::Release);
    let generation = h.generation.fetch_add(1, Ordering::AcqRel) + 1;
    write_id(&h.loaded_id, id);
    h.input_sum.store(input_sum, Ordering::Release);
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
    w.checked_at = mono_secs();
    if active > 1 {
        return;
    }
    let a = active as usize;
    let len = h.len[a].load(Ordering::Acquire) as usize;
    if len > w.max {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: gen={} bad length {}",
            generation,
            len
        );
        return;
    }
    // SAFETY: the current half of this process's own mapping, written before
    // `active` named it; nobody writes it while this process holds the lock
    let b = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
    let sum_ok = fnv64(b) == h.sum[a].load(Ordering::Acquire);
    let (ok, detail) = match cfm_certs::BlobView::open(b) {
        Err(e) => (false, format!("open: {e:?}")),
        Ok(v) => {
            let mut bad = 0usize;
            let mut probe = Vec::new();
            for (wild, name, pair) in v.names() {
                // each name asked as set_cert would ask for it: an exact
                // name as itself, a wildcard through a host under it. A name
                // set_cert can never reach (a wildcard of one label, a name
                // normalisation changes) is not asked.
                probe.clear();
                if wild {
                    probe.extend_from_slice(b"cfm-certs-probe.");
                }
                probe.extend_from_slice(name);
                if cfm_certs::normalize_name(&probe) != probe || (wild && !name.contains(&b'.')) {
                    continue;
                }
                let got = v.lookup_id(&probe);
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
                    safe(v.version()),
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
