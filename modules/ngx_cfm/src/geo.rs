//! `cfm_geo_table`: the country and the ASN of every address, in shared
//! memory (NATIVE-GEO.md, phase G2).
//!
//! With `cfm_geo_table <path>;` in the http block, each worker looks at the
//! table the cfm daemon builds (`/var/lib/cfm/edge-geo.bin`) every
//! `interval`. When the file changed, ONE worker (the claim, tried, never
//! waited on) reads it into the idle half of a zone, checks it there
//! (`cfm_geo::Check`: every rule of the layout, and the checksum) and then
//! makes that half the current one. A table that fails any of it leaves the
//! current one in place.
//!
//! The variables `$cfm_geo_cc` and `$cfm_asn` answer from it, for the
//! client's address as the real-IP module left it: a value, `--` / `0` (looked
//! up, no record), or "not found" (not reported: no directive, no table yet,
//! no database for the field, not an IP address). Nothing decides from them
//! here.
//!
//! **The load does not stop a worker that serves requests:** it runs in
//! slices of about `SLICE`, a timer tick each. The claim is held over those
//! ticks. Whoever leaves in the middle lets go of it: a worker that is told to
//! quit, or whose configuration a reload that kept the zone replaced, at its
//! next tick; one that dies, by nginx's master (`ngx_unlock_mutexes`). The half it was writing is
//! not the current one, so nobody reads it.
//!
//! **An empty zone is filled before a worker takes a connection** (`cold_start`;
//! a restart, a hot upgrade, another `max=`): one worker loads, the others
//! wait for it, `COLD_WAIT` at most.
//!
//! **A lookup takes no lock** (`cfm_certs::readers`, as the certificate
//! store): it pins the state word in its process' slot, and the loader writes
//! into no half a slot names. The bytes a lookup reads passed the check; it
//! still reads only through bounds checks, so a zone damaged later gives a
//! wrong answer or none, never a crash.
//!
//! Workers only, as `certs.rs`, and for its reason (`master_process off`).
//! Without the directive there is no zone and no timer.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
use std::ffi::OsStr;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use cfm_certs::ClaimWait;
use cfm_certs::readers::{self as rd, Readers};
use cfm_geo::{Answer, Check, Field, HEADER, SUM, View};
use ngx::core::Status;
use ngx::ffi::{
    ngx_connection_t,
    NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_command_t, ngx_conf_t, ngx_cycle_t,
    ngx_event_t, ngx_exiting, ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_log_t,
    ngx_msec_t, ngx_parse_size, ngx_parse_time, ngx_pool_cleanup_add, ngx_quit,
    ngx_shared_memory_add, ngx_shm_zone_t, ngx_shmtx_trylock, ngx_shmtx_unlock, ngx_slab_alloc,
    ngx_slab_pool_t, ngx_str_t, ngx_terminate, ngx_worker,
};
use ngx::ngx_log_error;

use crate::certs::MainConf;
use crate::shared::{
    ID_LEN, ReadErr, file_id, mono_secs, open_at, open_dir, own_owner, owner_dead, read_id, safe,
    str_of, write_id,
};

/// Default and bounds of `max=`, the size of ONE half (a table is about 12
/// MB; memory a table does not fill is never touched).
const MAX_DEFAULT: usize = 32 << 20;
const MAX_MIN: usize = 1 << 20;
const MAX_MAX: usize = 512 << 20;
/// Default and lower bound of `interval=`, in ms.
const INTERVAL_DEFAULT: ngx_msec_t = 10_000;
const INTERVAL_MIN: ngx_msec_t = 1_000;
/// The next look when another worker has the claim, or nothing is loaded:
/// that worker may not finish, and an empty zone reports nothing.
const SOON: ngx_msec_t = 1_000;

/// How long one tick of a load works, and the pause before the next.
const SLICE: Duration = Duration::from_millis(4);
const PAUSE: ngx_msec_t = 1;
/// The work between two looks at the clock: well under a millisecond.
const CHUNK: usize = 256 << 10;
const ENTRIES: usize = 64 << 10;

/// How long a new worker waits for the first table (`cold_start`), and how
/// often one that is not loading it looks.
const COLD_WAIT: Duration = Duration::from_secs(1);
const COLD_LOOK: Duration = Duration::from_millis(10);

/// A file whose load this many workers did not live to finish is left alone
/// until it changes, or a reload.
const STARTS: u32 = 3;
/// A claim held this long by one process is reported.
const CLAIM_SECS: u64 = 300;
/// The same trouble with the file is said again this often.
const SAY_AGAIN_SECS: u64 = 3600;

/// The directive's part of the module's main conf.
#[repr(C)]
pub struct Conf {
    path: ngx_str_t,
    max: usize,
    interval: ngx_msec_t,
    owner: u32,
    zone: *mut ngx_shm_zone_t,
    /// as `certs::MainConf`'s: the epoch of this configuration's workers, and
    /// the kept zone's header until `on_commit`
    epoch: u64,
    reused: *const c_void,
}

impl Default for Conf {
    fn default() -> Self {
        Conf {
            path: ngx_str_t { len: 0, data: ptr::null_mut() },
            max: 0,
            interval: 0,
            owner: 0,
            zone: ptr::null_mut(),
            epoch: 0,
            reused: ptr::null(),
        }
    }
}

const MAGIC: u64 = 0x4346_4d47_454f_5a31; // "CFMGEOZ1": the header's layout

/// The zone's header, made in the master for a new zone and kept by a reload.
/// `buf` and `max` never change; the rest is written by the claim's holder
/// (and `on_commit`), and read by anybody.
#[repr(C)]
struct Header {
    magic: u64,
    max: usize,
    buf: [usize; 2],
    /// `rd::pack`: the generation and the current half, in one word
    state: AtomicU64,
    len: [AtomicU64; 2],
    /// the last file dealt with, loaded (`tried_ok` 1) or refused (0)
    tried: [AtomicU64; ID_LEN],
    tried_ok: AtomicU32,
    /// the last file a load was started on, and how many of its loads did
    /// not come to an end
    started: [AtomicU64; ID_LEN],
    starts: AtomicU32,
    /// the newest configuration nginx committed (`certs.rs`, Header::epoch):
    /// a worker of an older one writes nothing more
    epoch: AtomicU64,
    /// the last trouble a worker said (its hash, 0 none) and when: one
    /// worker says it, not each
    said: AtomicU64,
    said_at: AtomicU64,
    /// for the status: the load behind each half, and the last trouble
    loads: [LoadedAt; 2],
    trouble: Trouble,
    readers: Readers,
}

/// When a half was loaded (Unix time) and what it took.
#[derive(Default)]
#[repr(C)]
struct LoadedAt {
    at: AtomicU64,
    ms: AtomicU64,
    work_us: AtomicU64,
    longest_us: AtomicU64,
}

/// The last trouble with the file, for the status. Two workers may write it
/// at once (`say` needs no claim) and one may read meanwhile: the text can
/// then be a mix of two, which is why the reader takes nothing from it but
/// printable ASCII.
#[derive(Default)]
#[repr(C)]
struct Trouble {
    /// Unix time, 0 none yet
    at: AtomicU64,
    /// the file was refused (1), or is tried again (0)
    refused: AtomicU32,
    text: [AtomicU64; 24],
}

impl Trouble {
    fn write(&self, refused: bool, what: &str) {
        let mut b = [0; 192];
        for (to, &c) in b.iter_mut().zip(what.as_bytes()) {
            *to = c;
        }
        for (to, w) in self.text.iter().zip(b.as_chunks::<8>().0) {
            to.store(u64::from_ne_bytes(*w), Ordering::Relaxed);
        }
        self.refused.store(u32::from(refused), Ordering::Relaxed);
        self.at.store(unix_secs(), Ordering::Release);
    }

    fn read(&self) -> Option<(u64, bool, String)> {
        let at = self.at.load(Ordering::Acquire);
        let mut s = String::new();
        for w in &self.text {
            for c in w.load(Ordering::Relaxed).to_ne_bytes() {
                if c != 0 {
                    s.push(if c == b' ' || c.is_ascii_graphic() { c as char } else { '?' });
                }
            }
        }
        (at != 0).then(|| (at, self.refused.load(Ordering::Relaxed) != 0, s))
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

const _: () = assert!(core::mem::align_of::<Header>() <= 8);
const _: () = assert!(core::mem::align_of::<Conf>() <= 8);

/// `cfm_geo_table <path> [max=<size>] [interval=<time>] [owner=<uid>];`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's
/// main conf.
pub unsafe extern "C" fn directive(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    fn no(why: &'static core::ffi::CStr) -> *mut c_char {
        why.as_ptr() as *mut c_char
    }
    // SAFETY: as above
    unsafe {
        let g = &mut (*(conf as *mut MainConf)).geo;
        if !g.path.data.is_null() {
            return no(c"is duplicate");
        }
        let args = (*cf).args;
        let v = (*args).elts as *mut ngx_str_t;
        let path = *v.add(1);
        if str_of(&path).first() != Some(&b'/') {
            return no(c"needs an absolute path");
        }
        let (mut max, mut interval, mut owner) = (MAX_DEFAULT, INTERVAL_DEFAULT, 0);
        for i in 2..(*args).nelts {
            let a = *v.add(i);
            let s = str_of(&a);
            let text = |rest: &[u8]| ngx_str_t { len: rest.len(), data: rest.as_ptr() as *mut u8 };
            if let Some(rest) = s.strip_prefix(b"max=") {
                let n = ngx_parse_size(&mut text(rest));
                if n < MAX_MIN as isize || n > MAX_MAX as isize {
                    return no(c"has an invalid max= (1m to 512m)");
                }
                max = n as usize;
            } else if let Some(rest) = s.strip_prefix(b"interval=") {
                let ms = ngx_parse_time(&mut text(rest), 0);
                if ms < INTERVAL_MIN as ngx_int_t {
                    return no(c"has an invalid interval= (1s or more)");
                }
                interval = ms as ngx_msec_t;
            } else if let Some(rest) = s.strip_prefix(b"owner=") {
                match core::str::from_utf8(rest).ok().and_then(|x| x.parse().ok()) {
                    Some(u) => owner = u,
                    None => return no(c"has an invalid owner= (a numeric uid)"),
                }
            } else {
                return no(c"has an unknown parameter (max=, interval=, owner=)");
            }
        }
        // two halves, the header, and the slab pool's own bookkeeping
        let mut name = ngx_str_t { len: b"cfm_geo_table".len(), data: b"cfm_geo_table".as_ptr() as *mut u8 };
        let zone = ngx_shared_memory_add(
            cf,
            &mut name,
            2 * max + max / 16 + (1 << 20),
            ptr::addr_of_mut!(crate::ngx_http_cfm_module) as *mut c_void,
        );
        if zone.is_null() {
            return no(c"could not add its shared memory zone");
        }
        if !(*zone).data.is_null() {
            return no(c"zone \"cfm_geo_table\" is already in use");
        }
        (*zone).init = Some(zone_init);
        (*zone).data = ptr::from_mut(g) as *mut c_void;
        *g = Conf { path, max, interval, owner, zone, epoch: 0, reused: ptr::null() };
        ptr::null_mut()
    }
}

/// The last epoch given to a configuration (the master keeps it).
static LAST_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The zone's init, in the master. `data` is the previous zone's header when
/// a reload keeps the zone (the same `max=`): its table stays.
unsafe extern "C" fn zone_init(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; its data is our Conf until here
    unsafe {
        let g = &mut *((*zone).data as *mut Conf);
        if !data.is_null() {
            let h = &*(data as *const Header);
            if h.magic != MAGIC || h.max != g.max {
                return Status::NGX_ERROR.into();
            }
            // nothing is written to the zone yet: this cycle can still fail
            // and leave the old workers in service (`on_commit`)
            let last = LAST_EPOCH.load(Ordering::Relaxed).max(h.epoch.load(Ordering::Acquire));
            LAST_EPOCH.store(last + 1, Ordering::Relaxed);
            g.epoch = last + 1;
            g.reused = data;
            (*zone).data = data;
            return Status::NGX_OK.into();
        }
        let sp = (*zone).shm.addr as *mut ngx_slab_pool_t;
        let h = ngx_slab_alloc(sp, core::mem::size_of::<Header>()) as *mut Header;
        let b0 = ngx_slab_alloc(sp, g.max) as usize;
        let b1 = ngx_slab_alloc(sp, g.max) as usize;
        if h.is_null() || b0 == 0 || b1 == 0 || !(h as usize).is_multiple_of(8) {
            return Status::NGX_ERROR.into();
        }
        ptr::write(
            h,
            Header {
                magic: MAGIC,
                max: g.max,
                buf: [b0, b1],
                state: AtomicU64::new(rd::EMPTY),
                len: Default::default(),
                tried: Default::default(),
                tried_ok: AtomicU32::new(0),
                started: Default::default(),
                starts: AtomicU32::new(0),
                epoch: AtomicU64::new(0),
                said: AtomicU64::new(0),
                said_at: AtomicU64::new(0),
                loads: Default::default(),
                trouble: Trouble::default(),
                readers: Readers::default(),
            },
        );
        (*zone).data = h as *mut c_void;
        Status::NGX_OK.into()
    }
}

/// In the master, once nginx committed a cycle that kept the zone: the old
/// workers write nothing more, and a file that was refused is judged again
/// (`owner=` may be another one now). A loaded one is not read again.
///
/// # Safety
/// The committed cycle's configuration, its zone mapped.
pub unsafe fn on_commit(g: &Conf) {
    if g.reused.is_null() {
        return;
    }
    // SAFETY: the kept zone's header
    let h = unsafe { &*(g.reused as *const Header) };
    h.epoch.fetch_max(g.epoch, Ordering::AcqRel);
    // whatever is still wrong is said again
    h.said.store(0, Ordering::Release);
    // paired with `Worker::refuse`
    fence(Ordering::SeqCst);
    h.starts.store(0, Ordering::Release);
    if h.tried_ok.load(Ordering::Acquire) == 0 {
        write_id(&h.tried, [0; ID_LEN]);
    }
}

/// What a worker needs of it. A worker is one thread.
struct Worker {
    ev: ngx_event_t,
    path: PathBuf,
    shown: String,
    interval: ngx_msec_t,
    owner: u32,
    max: usize,
    epoch: u64,
    header: *const Header,
    zone_bytes: usize,
    /// this process's own view of the halves (`init_worker` checked them)
    buf: [usize; 2],
    /// the zone's slab pool: its mutex is the claim. Nothing allocates from
    /// the zone after `zone_init`, so only this module takes it
    pool: *mut ngx_slab_pool_t,
    busy: ClaimWait,
    /// this process's reader slot and its name in it
    slot: Option<usize>,
    slot_owner: u64,
    slot_retry_at: u64,
    load: Option<Load>,
}

static mut WORKER: *mut Worker = ptr::null_mut();
/// The directive is there and this worker's part of it did not start.
static NOT_STARTED: AtomicBool = AtomicBool::new(false);

/// A load on its way, the claim held.
struct Load {
    file: File,
    id: [u64; ID_LEN],
    len: usize,
    half: usize,
    part: Part,
    sum: Sha256,
    began: Instant,
    worked: Duration,
    longest: Duration,
    slices: u32,
}

/// What a load does next, and from where.
enum Part {
    Read(usize),
    Sum(usize),
    Check(Check),
}

/// Why a load ends without a table.
enum Fail {
    /// the file: not read again until it changes
    File(String),
    /// anything else: tried again
    Other(String),
}

/// Whether the directive is there.
pub fn configured(mcf: Option<&MainConf>) -> bool {
    mcf.is_some_and(|m| !m.geo.zone.is_null())
}

/// From init_process, in a worker.
///
/// # Safety
/// A new worker with its live cycle.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, g: &Conf) {
    // SAFETY: the zone was made by the master before the fork
    unsafe {
        let log = (*cycle).log;
        if g.zone.is_null() || (*g.zone).data.is_null() {
            return;
        }
        // until the Worker is there
        NOT_STARTED.store(true, Ordering::Relaxed);
        let zone = &*g.zone;
        let h = &*(zone.data as *const Header);
        // a header that disagrees with this mapping or the configuration is
        // never followed
        let (lo, max) = (zone.shm.addr as usize, g.max);
        let parts = [(h.buf[0], max), (h.buf[1], max), (ptr::from_ref(h) as usize, size_of::<Header>())];
        let inside = parts.iter().all(|&(at, n)| {
            at >= lo && at.checked_add(n).is_some_and(|end| end <= lo + zone.shm.size)
        });
        let apart = |a: (usize, usize), b: (usize, usize)| a.0 + a.1 <= b.0 || b.0 + b.1 <= a.0;
        if h.magic != MAGIC
            || h.max != max
            || !inside
            || !apart(parts[0], parts[1])
            || !apart(parts[0], parts[2])
            || !apart(parts[1], parts[2])
        {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_geo_table: the zone's header does not match the configuration: not started"
            );
            return;
        }
        h.epoch.fetch_max(g.epoch, Ordering::AcqRel);
        let raw = str_of(&g.path);
        let slot_owner = own_owner();
        let w = Box::into_raw(Box::new(Worker {
            ev: core::mem::zeroed(),
            path: PathBuf::from(OsStr::from_bytes(raw)),
            shown: safe(raw),
            interval: g.interval,
            owner: g.owner,
            max,
            epoch: g.epoch,
            header: h,
            zone_bytes: zone.shm.size,
            buf: h.buf,
            pool: zone.shm.addr as *mut ngx_slab_pool_t,
            busy: ClaimWait::default(),
            slot: h.readers.claim(slot_owner, owner_dead),
            slot_owner,
            slot_retry_at: 0,
            load: None,
        }));
        WORKER = w;
        NOT_STARTED.store(false, Ordering::Relaxed);
        (*w).ev.handler = Some(tick);
        (*w).ev.data = w as *mut c_void;
        (*w).ev.log = log;
        // a pending tick never keeps a worker that is shutting down alive
        (*w).ev.set_cancelable(1);
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_geo_table: watching {} every {}ms",
            (*w).shown,
            (*w).interval
        );
        cold_start(&mut *w, h, log);
        // soon: a load may be on its way, or its file still to come. One
        // worker after the other, so that they do not all try the claim at once
        ngx_add_timer(ptr::addr_of_mut!((*w).ev), 1 + 5 * (ngx_worker as ngx_msec_t % 64));
    }
}

/// Whether nothing is loaded.
fn is_empty(h: &Header) -> bool {
    rd::half(h.state.load(Ordering::Acquire)) > 1
}

/// Whether this process was told to go. Not seen while `cold_start` waits: the
/// master says it over a channel the worker reads only later.
fn leaving() -> bool {
    // SAFETY: nginx's flags, set by its signal handlers in this process
    unsafe { ngx_exiting != 0 || ngx_quit != 0 || ngx_terminate != 0 }
}

/// An empty zone (a restart, a hot upgrade, another `max=`): the first table is
/// loaded here, before this worker takes a connection, so that no request
/// finds none. One worker loads, the others wait for it; connections queue in
/// the kernel meanwhile. A file that is not there, or is no good, holds nobody
/// up, and after `COLD_WAIT` the timer goes on with whatever is left to do.
/// The clock is read between two slices, so one read that hangs is not cut
/// short. Until this returns the process has no "worker process" title
/// (upgrade-restart.sh waits for one) and does not see a QUIT.
fn cold_start(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    if !is_empty(h) {
        return;
    }
    let began = Instant::now();
    let file = |w: &Worker| std::fs::symlink_metadata(&w.path).ok().map(|m| file_id(&m));
    while is_empty(h) && !w.stale(h) {
        let id = file(w);
        let mut busy = false;
        if w.load.is_none() {
            busy = w.look(h, log);
            w.busy.tick_end();
        }
        w.slice(h, log);
        if w.load.is_none() && is_empty(h) {
            // not this worker's to load, or not loaded (said there); another
            // file since is tried
            if !busy && id == file(w) {
                break;
            }
            std::thread::sleep(COLD_LOOK);
        }
        if is_empty(h) && began.elapsed() >= COLD_WAIT {
            w.say(h, log, &format!("no table after {}s at the start", COLD_WAIT.as_secs()));
            break;
        }
    }
    // SAFETY: nginx's own clock, in this process's only thread: the timers
    // set after this count from now, not from before the wait
    unsafe { ngx::ffi::ngx_time_update() };
}

/// From exit_process: lets go of the claim and the reader slot.
///
/// # Safety
/// In the worker's own thread.
pub unsafe fn exit_worker() {
    // SAFETY: this worker's own state; the zone is mapped for its whole life
    unsafe {
        let w = ptr::addr_of!(WORKER).read();
        if w.is_null() {
            return;
        }
        let w = &mut *w;
        let h = &*w.header;
        w.put_off(h);
        if let Some(slot) = w.slot.take() {
            h.readers.release(slot, w.slot_owner);
        }
    }
}

unsafe extern "C" fn tick(ev: *mut ngx_event_t) {
    // SAFETY: our event, its data our Worker, in the worker's own thread
    unsafe {
        let w = &mut *((*ev).data as *mut Worker);
        let h = &*w.header;
        if leaving() || w.stale(h) {
            // a worker that drains, or of an older configuration, loads no
            // more; its lookups go on
            w.put_off(h);
            return;
        }
        let log = (*ev).log;
        let mut refused = false;
        if w.load.is_none() {
            refused = w.look(h, log);
            w.busy.tick_end();
        }
        w.slice(h, log);
        ngx_add_timer(
            ev,
            match w.load {
                Some(_) => PAUSE,
                None if refused || is_empty(h) => SOON.min(w.interval),
                None => w.interval,
            },
        );
    }
}

impl Worker {
    /// Whether a reload replaced this worker's configuration.
    fn stale(&self, h: &Header) -> bool {
        h.epoch.load(Ordering::Acquire) != self.epoch
    }

    fn claim(&mut self, h: &Header, log: *mut ngx_log_t) -> bool {
        // SAFETY: the zone's slab pool, mapped for this worker's whole life
        let holder = unsafe {
            let m = ptr::addr_of_mut!((*self.pool).mutex);
            if ngx_shmtx_trylock(m) != 0 {
                self.busy.taken();
                return true;
            }
            if (*m).lock.is_null() { 0 } else { *(*m).lock }
        };
        if self.busy.refused(holder, mono_secs(), CLAIM_SECS) {
            self.say(h, log, &format!("pid {holder} has held the claim over {CLAIM_SECS}s, nothing loads until it lets go"));
        }
        false
    }

    fn unclaim(&self) {
        // SAFETY: the zone's slab mutex, held by this process
        unsafe { ngx_shmtx_unlock(ptr::addr_of_mut!((*self.pool).mutex)) };
    }

    /// A load given up for this worker's own reasons, not the file's: another
    /// one makes it.
    fn put_off(&mut self, h: &Header) {
        if self.load.take().is_some() {
            Self::uncount(h);
            self.unclaim();
        }
    }

    /// A start that this worker lived through. Under the claim.
    fn uncount(h: &Header) {
        // (0 already after `refuse`, or a reload meanwhile)
        let n = h.starts.load(Ordering::Acquire);
        h.starts.store(n.saturating_sub(1), Ordering::Release);
    }

    /// Trouble that may pass: said once, by one worker, then hourly.
    fn say(&self, h: &Header, log: *mut ngx_log_t, what: &str) {
        let mut hash = DefaultHasher::new();
        what.hash(&mut hash);
        let (this, now) = (hash.finish() | 1, mono_secs());
        let last = h.said.load(Ordering::Acquire);
        if last == this && now.saturating_sub(h.said_at.load(Ordering::Acquire)) < SAY_AGAIN_SECS {
            return;
        }
        h.said_at.store(now, Ordering::Release);
        // of the workers that find it at once, one says it (after an hour
        // the word is the same, and a second line is no harm)
        if h.said.compare_exchange(last, this, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_geo_table: {} not loaded: {} (kept what is loaded, tried again)",
            self.shown,
            what
        );
        h.trouble.write(false, what);
    }

    /// The file is not a table, and is not read again until it changes.
    /// Under the claim.
    fn refuse(&self, h: &Header, log: *mut ngx_log_t, id: [u64; ID_LEN], why: &str) {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_geo_table: refused {}: {} (kept what is loaded)",
            self.shown,
            why
        );
        h.trouble.write(true, why);
        // what was said before it is over: the same word after it is news
        h.said.store(0, Ordering::Release);
        h.tried_ok.store(0, Ordering::Release);
        write_id(&h.tried, id);
        h.starts.store(0, Ordering::Release);
        // A reload committed meanwhile judges the file again (`on_commit`).
        // The master raises the epoch and then reads what is written here;
        // this worker writes and then reads the epoch: one of them sees the
        // other.
        fence(Ordering::SeqCst);
        if self.stale(h) {
            write_id(&h.tried, [0; ID_LEN]);
        }
    }

    /// Looks whether the file is another one, and starts its load. Whether
    /// another worker had the claim.
    fn look(&mut self, h: &Header, log: *mut ngx_log_t) -> bool {
        if self.slot.is_none() && mono_secs() >= self.slot_retry_at {
            // every slot was a live process's, or its own start time was
            // unreadable: until it has one its lookups say "not reported"
            self.slot_retry_at = mono_secs() + 60;
            if self.slot_owner == 0 {
                self.slot_owner = own_owner();
            }
            self.slot = h.readers.claim(self.slot_owner, owner_dead);
            if self.slot.is_none() {
                ngx_log_error!(
                    NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_geo_table: no reader slot for this worker: it reports nothing"
                );
            }
        }
        // lstat: a link is another file, and is refused at the open
        let id = match std::fs::symlink_metadata(&self.path) {
            Ok(m) => file_id(&m),
            Err(e) => {
                self.say(h, log, &e.to_string());
                return false;
            }
        };
        if id == read_id(&h.tried) {
            if h.said.load(Ordering::Acquire) != 0 {
                h.said.store(0, Ordering::Release);
            }
            return false;
        }
        if !self.claim(h, log) {
            return true;
        }
        if id != read_id(&h.tried) {
            self.start(h, log, id);
            if self.load.is_none() {
                Self::uncount(h);
            }
        }
        if self.load.is_none() {
            self.unclaim();
        }
        false
    }

    /// Under the claim: `load` is set, or the reason why not was said.
    fn start(&mut self, h: &Header, log: *mut ngx_log_t, id: [u64; ID_LEN]) {
        if id != read_id(&h.started) {
            write_id(&h.started, id);
            h.starts.store(0, Ordering::Release);
        } else if h.starts.load(Ordering::Acquire) >= STARTS {
            return self.refuse(h, log, id, "its loads never came to an end");
        }
        // counted before anything of the file is touched, so that a death
        // anywhere from here on counts
        h.starts.fetch_add(1, Ordering::AcqRel);
        let opened = open_dir(&self.path, self.owner)
            .and_then(|(d, name)| open_at(self.owner, &d, &name, Some(id), self.max as u64));
        let (file, len) = match opened {
            Ok((f, m)) => (f, m.len() as usize),
            Err(ReadErr::Moved) => return,
            Err(ReadErr::Absent) => return self.say(h, log, "it is gone"),
            Err(ReadErr::Io(e)) => return self.say(h, log, &e),
            Err(ReadErr::Refused(id, e)) => return self.refuse(h, log, id, &e),
        };
        if len < HEADER {
            return self.refuse(h, log, id, &format!("{len} bytes: not a table"));
        }
        let half = usize::from(rd::half(h.state.load(Ordering::SeqCst)) == 0);
        // a lookup takes a microsecond: one that is still in the idle half is
        // a process that died there (its slot is cleared) or was stopped
        let b = h.readers.busy(half as u32, Some(&owner_dead));
        if b.live != 0 {
            self.say(h, log, &format!("pid {} is still in the old table", b.pid));
            return;
        }
        let Some(sum) = Sha256::new() else {
            return self.say(h, log, "SHA-256 is not available");
        };
        h.len[half].store(0, Ordering::Release);
        self.load = Some(Load {
            file,
            id,
            len,
            half,
            part: Part::Read(0),
            sum,
            began: Instant::now(),
            worked: Duration::ZERO,
            longest: Duration::ZERO,
            slices: 0,
        });
    }

    /// One slice of the load, if there is one.
    fn slice(&mut self, h: &Header, log: *mut ngx_log_t) {
        let Some(mut l) = self.load.take() else {
            return;
        };
        // SAFETY: the idle half of this process's mapping, `len` at most
        // `max` (`open_at`); under the claim nobody else writes it, and no
        // reader is in it (`start`) nor can enter while it is not current
        let b = unsafe { core::slice::from_raw_parts_mut(self.buf[l.half] as *mut u8, l.len) };
        let t = Instant::now();
        let r = loop {
            match l.work(b) {
                Ok(false) if t.elapsed() < SLICE => (),
                r => break r,
            }
        };
        let took = t.elapsed();
        l.slices += 1;
        l.worked += took;
        l.longest = l.longest.max(took);
        match r {
            Ok(false) => {
                self.load = Some(l);
                return;
            }
            Ok(true) => self.publish(h, log, &l, b),
            Err(Fail::File(why)) => self.refuse(h, log, l.id, &why),
            Err(Fail::Other(why)) => {
                self.say(h, log, &why);
                self.load = Some(l);
                return self.put_off(h);
            }
        }
        self.unclaim();
    }

    fn publish(&self, h: &Header, log: *mut ngx_log_t, l: &Load, b: &[u8]) {
        let generation = rd::generation(h.state.load(Ordering::SeqCst)) + 1;
        let (us, ms) = (|d: Duration| d.as_micros(), l.began.elapsed().as_millis());
        let took = &h.loads[l.half];
        took.at.store(unix_secs(), Ordering::Release);
        took.ms.store(ms as u64, Ordering::Release);
        took.work_us.store(us(l.worked) as u64, Ordering::Release);
        took.longest_us.store(us(l.longest) as u64, Ordering::Release);
        h.len[l.half].store(l.len as u64, Ordering::Release);
        h.state.store(rd::pack(generation, 0, l.half as u32), Ordering::SeqCst);
        write_id(&h.tried, l.id);
        h.tried_ok.store(1, Ordering::Release);
        h.said.store(0, Ordering::Release); // no trouble stands now
        h.starts.store(0, Ordering::Release);
        let Some(v) = View::open(b) else { return };
        let n = v.counts();
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_geo_table: loaded gen={} bytes={} ipv4={} ipv6={} pairs={} country={}:{} asn={}:{} ms={} slices={} work_us={} longest_us={}",
            generation,
            l.len,
            n.ipv4,
            n.ipv6,
            n.pairs,
            v.country().name(),
            v.country().build,
            v.asn().name(),
            v.asn().build,
            ms,
            l.slices,
            us(l.worked),
            us(l.longest)
        );
    }

    /// The answer, and when its ASN database was built.
    fn lookup(&self, a: &Address) -> Option<(Answer, u64)> {
        self.current(|v, _, _| {
            let a = match a {
                Address::V4(a) => v.lookup4(u32::from_be_bytes(*a)),
                Address::V6(a) => v.lookup6(a),
            }?;
            Some((a, v.asn().build as u64))
        })?
    }

    /// Reads the table in use, its generation and its half. None: nothing is
    /// loaded, or this worker has no reader slot.
    fn current<T>(&self, read: impl FnOnce(&View, u64, usize) -> T) -> Option<T> {
        let slot = self.slot?;
        // SAFETY: the zone's header, mapped for this worker's life
        let h = unsafe { &*self.header };
        let state = h.readers.pin(slot, &h.state)?;
        let half = rd::half(state) as usize;
        if half > 1 {
            return None; // nothing loaded: nothing was pinned
        }
        let len = (h.len[half].load(Ordering::Acquire) as usize).min(self.max);
        // SAFETY: the half the pinned word names: written before the word
        // named it, and not again until `unpin`
        let b = unsafe { core::slice::from_raw_parts(self.buf[half] as *const u8, len) };
        let r = View::open(b).map(|v| read(&v, rd::generation(state), half));
        h.readers.unpin(slot);
        r
    }

    /// The table's part of the status, as JSON.
    fn status(&self, o: &mut String) {
        // SAFETY: the zone's header, mapped for this worker's life
        let h = unsafe { &*self.header };
        let get = |a: &AtomicU64| a.load(Ordering::Acquire);
        let _ = write!(o, r#"{{"state":"shadow","path":"#);
        crate::status::text(o, &self.shown);
        let _ = write!(
            o,
            r#","interval_ms":{},"max_bytes":{},"zone_bytes":{},"used_bytes":{},"reader_slot":{}"#,
            self.interval,
            self.max,
            self.zone_bytes,
            get(&h.len[0]) + get(&h.len[1]),
            self.slot.is_some(),
        );
        // null: nothing is loaded, or (no reader slot) this worker cannot say
        o.push_str(r#","table":"#);
        let read = self.current(|v, generation, half| {
            let (n, l) = (v.counts(), &h.loads[half]);
            let _ = write!(
                o,
                r#"{{"gen":{},"bytes":{},"ipv4":{},"ipv6":{},"pairs":{},"loaded_at":{},"ms":{},"work_us":{},"longest_us":{}"#,
                generation,
                get(&h.len[half]),
                n.ipv4,
                n.ipv6,
                n.pairs,
                get(&l.at),
                get(&l.ms),
                get(&l.work_us),
                get(&l.longest_us),
            );
            for (name, d) in [("country", v.country()), ("asn", v.asn())] {
                let _ = write!(o, r#","{name}":{{"from":"{}","build":{}}}"#, d.name(), d.build);
            }
            o.push('}');
        });
        if read.is_none() {
            o.push_str("null");
        }
        o.push_str(r#","trouble":"#);
        match h.trouble.read() {
            None => o.push_str("null"),
            Some((at, refused, why)) => {
                // it stands while the file on disk is the refused one, or
                // what could not be read has not been read since
                let file = h.tried_ok.load(Ordering::Acquire) == 0 && read_id(&h.tried) != [0; ID_LEN];
                let now = if refused { file } else { h.said.load(Ordering::Acquire) != 0 };
                let _ = write!(o, r#"{{"at":{at},"refused":{refused},"now":{now},"why":"#);
                crate::status::text(o, &why);
                o.push('}');
            }
        }
        o.push('}');
    }
}

impl Load {
    /// A little more of the load. `Ok(true)`: the table is whole and good.
    fn work(&mut self, b: &mut [u8]) -> Result<bool, Fail> {
        match &mut self.part {
            Part::Read(at) => {
                let to = self.len.min(*at + CHUNK);
                match self.file.read(&mut b[*at..to]) {
                    Ok(0) => return Err(Fail::File("cut short while it was read".into())),
                    Ok(n) => *at += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                    Err(e) => return Err(Fail::Other(e.to_string())),
                }
                if *at == self.len {
                    // before the checksum, which needs a whole header
                    Check::header(b, self.len as u64).map_err(Fail::File)?;
                    self.part = Part::Sum(0);
                }
            }
            Part::Sum(at) => {
                let (from, to) = (*at, self.len.min(*at + CHUNK).max(HEADER));
                let ok = if from == 0 {
                    self.sum.add(&b[..SUM.start])
                        && self.sum.add(&[0; SUM.end - SUM.start])
                        && self.sum.add(&b[SUM.end..to])
                } else {
                    self.sum.add(&b[from..to])
                };
                *at = to;
                if to == self.len || !ok {
                    let sum = self.sum.finish().filter(|_| ok);
                    let sum = sum.ok_or_else(|| Fail::Other("SHA-256 failed".into()))?;
                    if b[SUM] != sum {
                        return Err(Fail::File("damaged: the checksum does not match".into()));
                    }
                    self.part = Part::Check(Check::header(b, self.len as u64).map_err(Fail::File)?);
                }
            }
            Part::Check(check) => return check.step(b, ENTRIES).map_err(Fail::File),
        }
        Ok(false)
    }
}

/// The table's part of the module's status (status.rs).
pub fn status(o: &mut String) {
    // SAFETY: the Worker lives for the worker's whole life, and this runs in
    // its thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if !w.is_null() {
        // SAFETY: as above
        unsafe { &*w }.status(o);
    } else if NOT_STARTED.load(Ordering::Relaxed) {
        o.push_str(r#"{"state":"failed"}"#);
    } else {
        o.push_str(r#"{"state":"off"}"#);
    }
}

unsafe extern "C" {
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(ctx: *mut c_void);
    fn EVP_sha256() -> *const c_void;
    fn EVP_DigestInit_ex(ctx: *mut c_void, md: *const c_void, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut c_void, d: *const c_void, n: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut c_void, md: *mut u8, len: *mut u32) -> c_int;
}

/// OpenSSL's SHA-256, a part at a time.
struct Sha256(*mut c_void);

impl Sha256 {
    fn new() -> Option<Sha256> {
        // SAFETY: OpenSSL's own constructors; the context is freed by Drop
        unsafe {
            let c = Sha256(EVP_MD_CTX_new());
            (!c.0.is_null() && EVP_DigestInit_ex(c.0, EVP_sha256(), ptr::null_mut()) == 1).then_some(c)
        }
    }

    fn add(&mut self, b: &[u8]) -> bool {
        // SAFETY: a live context, and `b` is readable for its length
        unsafe { EVP_DigestUpdate(self.0, b.as_ptr().cast(), b.len()) == 1 }
    }

    fn finish(&mut self) -> Option<[u8; 32]> {
        let mut md = [0; 32];
        // SAFETY: a live context, and `md` holds the 32 bytes of a SHA-256
        unsafe { EVP_DigestFinal_ex(self.0, md.as_mut_ptr(), ptr::null_mut()) == 1 }.then_some(md)
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: ours, freed once (null is allowed)
        unsafe { EVP_MD_CTX_free(self.0) };
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Address {
    V4([u8; 4]),
    V6([u8; 16]),
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// The client's address, as the real-IP module left it. None for a unix
/// socket.
///
/// # Safety
/// A live request.
unsafe fn client(r: *mut ngx_http_request_t) -> Option<Address> {
    // SAFETY: a live request's connection; `socklen` bytes of its sockaddr
    // are readable, the family first (Linux)
    unsafe {
        let c = &*(*r).connection;
        if c.sockaddr.is_null() || c.socklen < 2 {
            return None;
        }
        let b = core::slice::from_raw_parts(c.sockaddr as *const u8, c.socklen as usize);
        match u16::from_ne_bytes([b[0], b[1]]) {
            AF_INET => Some(Address::V4(b.get(4..8)?.try_into().ok()?)),
            AF_INET6 => Some(Address::V6(b.get(8..24)?.try_into().ok()?)),
            _ => None,
        }
    }
}

/// The address of a connection's client, an IPv4 one as it is mapped into IPv6.
///
/// # Safety
/// A live connection.
pub unsafe fn peer(c: *mut ngx_connection_t) -> Option<core::net::Ipv6Addr> {
    // SAFETY: as in `client`
    unsafe {
        let (c, v4) = (&*c, |b: [u8; 4]| core::net::Ipv4Addr::from(b).to_ipv6_mapped());
        if c.sockaddr.is_null() || c.socklen < 2 {
            return None;
        }
        let b = core::slice::from_raw_parts(c.sockaddr as *const u8, c.socklen as usize);
        match u16::from_ne_bytes([b[0], b[1]]) {
            AF_INET => Some(v4(b.get(4..8)?.try_into().ok()?)),
            AF_INET6 => Some(<[u8; 16]>::try_from(b.get(8..24)?).ok()?.into()),
            _ => None,
        }
    }
}

/// What a request was told, in its pool: both variables come from one lookup,
/// so from one table, whenever they are read.
struct Told {
    mark: u64,
    /// the ASN database's
    build: u64,
    who: Address,
    /// the variables' text, in this order; an empty one is "not reported"
    len: [u8; 2],
    text: [[u8; 10]; 2],
}

const _: () = assert!(core::mem::align_of::<Told>() <= 8);

/// The cleanup handler that says a pool entry is a `Told`. It writes a word
/// of its own so that no other handler has the same code: the linker may give
/// equal functions one address.
unsafe extern "C" fn told_mark(data: *mut c_void) {
    // SAFETY: the Told `told` put there, its pool still whole
    unsafe { (*(data as *mut Told)).mark = MAGIC };
}

/// The request's answer: looked up on the first use, and again only if the
/// address became another one.
///
/// # Safety
/// A live request.
unsafe fn told<'a>(w: &Worker, r: *mut ngx_http_request_t) -> Option<&'a Told> {
    // SAFETY: the main request and its pool outlive this call and the
    // variable's value; an entry is written before it can be found
    unsafe {
        let who = client(r)?;
        let pool = (*(*r).main).pool;
        let mut c = (*pool).cleanup;
        while !c.is_null() {
            let ours: unsafe extern "C" fn(*mut c_void) = told_mark;
            if (*c).handler.is_some_and(|h| ptr::fn_addr_eq(h, ours)) {
                let t = &*((*c).data as *const Told);
                if t.who == who {
                    return Some(t);
                }
            }
            c = (*c).next;
        }
        let (a, build) = w.lookup(&who)?;
        let c = ngx_pool_cleanup_add(pool, size_of::<Told>());
        if c.is_null() {
            return None;
        }
        let t = (*c).data as *mut Told;
        ptr::write(t, Told::new(who, a, build));
        (*c).handler = Some(told_mark);
        Some(&*t)
    }
}

/// The country and the network of the request's own client; None where they are not reported or there is no record.
///
/// # Safety
/// A live request.
pub unsafe fn of_client(r: *mut ngx_http_request_t) -> (Option<[u8; 2]>, Option<u32>) {
    // SAFETY: as in `variable`
    unsafe {
        let w = ptr::addr_of!(WORKER).read();
        let Some(t) = (if w.is_null() { None } else { told(&*w, r) }) else { return (None, None) };
        let text = |i: usize| &t.text[i][..t.len[i].into()];
        let country = text(0).try_into().ok().filter(|c| c != b"--");
        (country, core::str::from_utf8(text(1)).ok().and_then(|n| n.parse().ok()).filter(|n| *n > 0))
    }
}

/// The network of the request's own client, 0 where there is no record, and its database's build. The outer None: there is no table;
/// the inner one: it is not reported.
///
/// # Safety
/// A live request.
pub unsafe fn asn_of(r: *mut ngx_http_request_t) -> Option<Option<(u32, u64)>> {
    // SAFETY: as in `variable`
    unsafe {
        let w = ptr::addr_of!(WORKER).read();
        if w.is_null() {
            return NOT_STARTED.load(Ordering::Relaxed).then_some(None);
        }
        let t = told(&*w, r);
        Some(t.and_then(|t| core::str::from_utf8(&t.text[1][..t.len[1].into()]).ok()?.parse().ok().map(|n| (n, t.build))))
    }
}

impl Told {
    fn new(who: Address, a: Answer, build: u64) -> Told {
        let mut t = Told { mark: 0, build, who, len: [0; 2], text: [[0; 10]; 2] };
        match a.country {
            Field::NotReported => (),
            Field::NoRecord => t.put(0, b"--"),
            Field::Value(cc) => t.put(0, &cc),
        }
        match a.asn {
            Field::NotReported => (),
            Field::NoRecord => t.put(1, b"0"),
            Field::Value(n) => t.put(1, n.to_string().as_bytes()), // 10 digits at most
        }
        t
    }

    fn put(&mut self, i: usize, s: &[u8]) {
        for (to, &c) in self.text[i].iter_mut().zip(s) {
            *to = c;
        }
        self.len[i] = s.len().min(self.text[i].len()) as u8;
    }
}

/// `$cfm_geo_cc` (`data` 0) and `$cfm_asn` (1).
///
/// # Safety
/// nginx asks for a variable of a live request.
pub unsafe extern "C" fn variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    data: usize,
) -> ngx_int_t {
    // SAFETY: as above; the Worker lives for the worker's whole life
    unsafe {
        let v = &mut *v;
        let w = ptr::addr_of!(WORKER).read();
        let i = data.min(1);
        let t = if w.is_null() { None } else { told(&*w, r) };
        match t {
            Some(t) if t.len[i] != 0 => {
                v.set_valid(1);
                v.set_no_cacheable(1);
                v.set_not_found(0);
                v.set_len(u32::from(t.len[i]));
                v.data = t.text[i].as_ptr() as *mut u8;
            }
            _ => v.set_not_found(1),
        }
    }
    Status::NGX_OK.into()
}
