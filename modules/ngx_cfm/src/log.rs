//! `cfm_log <socket>;` (http block): one line of every request to CFM's daemon, on the unix socket it listens on
//! (NATIVE-LOG.md; the line itself: `cfm_log`). Without it nothing is installed.
//!
//! A line is made in the log phase, when the answer is out, and waits in this worker's own queue (`cfm_log::queue`). A
//! timer sends what waits, 0.1 s after the first line; so does a line that finds a lot waiting. Nothing ever waits for the
//! daemon: the socket is asked to take what it can at once, and the rest goes at the next tick.
//!
//! While there is no daemon (it restarts, or is stopped) the lines stay, `KEEP_SECS` and `KEEP_BYTES` a worker at most, the newest;
//! they go when it is back. A line that the end of a connection cut in two is sent again whole: the daemon
//! reads none that has no end. What the daemon had received and not read when it ended is lost, as before.
//!
//! A new connection is given nothing for a moment, and each is asked whether it is still open before it is given more: a daemon at
//! its limit of connections takes one and closes it, and what was written to it would be gone.
//!
//! A worker that ends gives what it has first, in `EXIT_WAIT` altogether. What is left then goes into shared memory
//! (`Counts::left`), `LEFT_BYTES` at most, for the workers that go on: an upgrade of CFM restarts the daemon and reloads the edge. The counts
//! of all workers are there too, in the status as `log`.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write as _;
use core::ptr;
use std::cell::Cell;
use std::io::{self, Read as _, Write as _};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicI64, AtomicPtr, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use cfm_log::queue::{Dropped, Queue};
use cfm_log::{Request, Tls};
use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_CRIT, NGX_LOG_INFO, NGX_LOG_NOTICE, NGX_LOG_WARN, ngx_add_timer, ngx_array_push, ngx_command_t, ngx_conf_t, ngx_cycle_t,
    ngx_event_t, ngx_hash_key, ngx_http_get_variable, ngx_http_handler_pt, ngx_http_phases_NGX_HTTP_LOG_PHASE, ngx_http_request_t,
    ngx_http_variable_t, ngx_http_variable_value_t, ngx_int_t, ngx_list_t, ngx_msec_t, ngx_shared_memory_add, ngx_shm_zone_t,
    ngx_shmtx_lock, ngx_shmtx_unlock, ngx_slab_alloc, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t, ngx_table_elt_t, ngx_time, ngx_worker,
};
use ngx::http::{HttpModuleMainConf, NgxHttpCoreModule};
use ngx::ngx_log_error;

use crate::shared::{safe, str_of};

/// How long a line waits for others, in ms.
const TICK: ngx_msec_t = 100;
/// ... for the daemon to read what the socket holds; twice as long each time, up to TICK.
const FULL: ngx_msec_t = 10;
/// ... for a daemon that is not there: twice as long each time, up to this.
const AWAY_MAX: ngx_msec_t = 1_000;
/// This much is not left waiting for the timer.
const EAGER: usize = 256 << 10;
/// Sent in one go at most: a worker has requests to answer.
const TURN: usize = 1 << 20;
const KEEP_BYTES: usize = 4 << 20;
/// The daemon looks at the last 2 minutes.
const KEEP_SECS: u64 = 120;
const IDLE: ngx_msec_t = 1_000;
const EXIT_WAIT: Duration = Duration::from_millis(300);
/// A daemon that takes nothing for so long is no daemon.
const STUCK: Duration = Duration::from_secs(5);
/// What workers that end may leave for the others.
const LEFT_BYTES: usize = 2 << 20;

const MAGIC: u64 = 0x4346_4d4c_4f47_3032; // "CFMLOG02"
/// Room for the counts, the lines left, and the slab pool's own pages.
const ZONE: usize = LEFT_BYTES + (128 << 10);

/// The directive's part of the main conf.
#[repr(C)]
pub struct Conf {
    path: ngx_str_t,
    zone: *mut ngx_shm_zone_t,
}

impl Default for Conf {
    fn default() -> Self {
        Conf { path: ngx_str_t { len: 0, data: ptr::null_mut() }, zone: ptr::null_mut() }
    }
}

/// What all workers did since the edge's start; a reload keeps it.
#[repr(C)]
struct Counts {
    magic: u64,
    since: AtomicI64,
    sent: AtomicU64,
    sent_at: AtomicI64,
    /// lines that waited too long, or were too many
    dropped: AtomicU64,
    dropped_at: AtomicI64,
    /// lines that could not be made
    failed: AtomicU64,
    failed_at: AtomicI64,
    /// the last time the daemon was not there
    away_at: AtomicI64,
    /// uploads that could not be handed over, and forms that came while there was no policy to go by (uploads.rs)
    uploads_failed: AtomicU64,
    uploads_failed_at: AtomicI64,
    uploads_unknown: AtomicU64,
    uploads_unknown_at: AtomicI64,
    /// whether a TLS connection's first request had cfm-edge's fingerprints
    fp: [AtomicU64; FP.len()],
    /// the lines that workers left when they ended, whole ones; under the pool's lock
    left_len: AtomicU64,
    left: *mut u8,
    pool: *mut ngx_slab_pool_t,
}

impl Counts {
    fn locked(&self, f: impl FnOnce()) {
        // SAFETY: the zone's own pool, mapped where the master made it. The master lets go of the lock of a worker that dies with it
        unsafe {
            let lock = &raw mut (*self.pool).mutex;
            ngx_shmtx_lock(lock);
            f();
            ngx_shmtx_unlock(lock);
        }
    }
}

/// `*_run`: how many in a row had none, so that a loss shows at once.
const FP: [&str; 9] = ["seen", "none", "panel", "panel_none", "q_seen", "q_none", "none_run", "panel_none_run", "q_none_run"];

static COUNTS: AtomicPtr<Counts> = AtomicPtr::new(ptr::null_mut());

fn counts() -> Option<&'static Counts> {
    // SAFETY: the zone outlives the worker's cycle, and only its atomics change
    unsafe { COUNTS.load(Relaxed).as_ref() }
}

fn now() -> i64 {
    ngx_time() as i64
}

/// `cfm_log <absolute path>;`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    let no = |why: &'static core::ffi::CStr| why.as_ptr() as *mut c_char;
    // SAFETY: as above; NGX_CONF_TAKE1: one argument
    unsafe {
        let c = &mut (*(conf as *mut crate::certs::MainConf)).log;
        if !c.path.data.is_null() {
            return no(c"is duplicate");
        }
        let path = *((*(*cf).args).elts as *const ngx_str_t).add(1);
        if str_of(&path).first() != Some(&b'/') || path.len > SUN_PATH - 1 {
            return no(c"needs an absolute path, of 107 bytes at most");
        }
        let mut name = ngx::ngx_string!("cfm_log");
        c.zone = ngx_shared_memory_add(cf, &mut name, ZONE, &raw mut crate::ngx_http_cfm_module as *mut c_void);
        if c.zone.is_null() {
            return no(c"has no memory");
        }
        (*c.zone).init = Some(init_zone);
        c.path = path;
        ptr::null_mut()
    }
}

/// In the master; `data` is the counts when a reload keeps the zone. It never fails: without them nothing is counted.
unsafe extern "C" fn init_zone(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        if !data.is_null() && (*(data as *const Counts)).magic == MAGIC {
            (*zone).data = data;
            return Status::NGX_OK.into();
        }
        let pool = (*zone).shm.addr as *mut ngx_slab_pool_t;
        let c = ngx_slab_calloc(pool, size_of::<Counts>()) as *mut Counts;
        if !c.is_null() && c.is_aligned() {
            // (zeroed: every count is 0)
            (*c).magic = MAGIC;
            (*c).since.store(now(), Relaxed);
            // (null: nothing is left for the next)
            (*c).left = ngx_slab_alloc(pool, LEFT_BYTES) as *mut u8;
            (*c).pool = pool;
        }
        (*zone).data = c as *mut c_void;
        Status::NGX_OK.into()
    }
}

/// The log phase's handler, where the configuration has the directive. False: no memory.
///
/// # Safety
/// `cf` is the http block being finished.
pub unsafe fn install(cf: *mut ngx_conf_t, c: &Conf) -> bool {
    if c.path.data.is_null() {
        return true;
    }
    // SAFETY: as above
    unsafe {
        let Some(core) = NgxHttpCoreModule::main_conf_mut(&*cf) else { return false };
        let h = ngx_array_push(&mut core.phases[ngx_http_phases_NGX_HTTP_LOG_PHASE as usize].handlers) as *mut ngx_http_handler_pt;
        if h.is_null() {
            return false;
        }
        *h = Some(phase);
        true
    }
}

struct Worker {
    ev: ngx_event_t,
    /// a tick is on the way for lines that wait; else only the idle one
    armed: bool,
    queue: Queue,
    path: Vec<u8>,
    to: Option<UnixStream>,
    /// 0: the daemon was there last time; more, how long until it is asked again
    away: ngx_msec_t,
    /// 0: the socket took all of it last time; more, how long until it is asked again
    full: ngx_msec_t,
    /// `to` was made a moment ago, and nothing was given to it
    new: bool,
    /// since when the socket has taken nothing
    stuck: Option<Instant>,
    /// the variables that the configuration's own `set` makes, by their index
    set: [Option<usize>; SET.len()],
}

/// A request that nginx refused before its `set`s ran, or that a server without them had, has none: nginx would log a warning for
/// each time it is asked.
const SET: [&str; 2] = ["cfm_upstream", "cfm_micro_why"];

thread_local! {
    static WORKER: Cell<*mut Worker> = const { Cell::new(ptr::null_mut()) };
}

/// The worker's own. It is there for the process's life, and one thread's; nothing below runs inside another of its calls.
fn worker() -> Option<&'static mut Worker> {
    // SAFETY: as above
    unsafe { WORKER.get().as_mut() }
}

/// # Safety
/// A new worker with its live cycle and that cycle's conf.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    if c.path.data.is_null() {
        return;
    }
    // SAFETY: as above
    unsafe {
        COUNTS.store((*c.zone).data as *mut Counts, Relaxed);
        let mut set = [None; SET.len()];
        if let Some(core) = NgxHttpCoreModule::main_conf(&*cycle) {
            let all = core::slice::from_raw_parts(core.variables.elts as *const ngx_http_variable_t, core.variables.nelts);
            for (i, name) in SET.iter().enumerate() {
                set[i] = all.iter().position(|v| str_of(&v.name) == name.as_bytes());
            }
        }
        let path = str_of(&c.path).to_vec();
        ngx_log_error!(NGX_LOG_INFO, (*cycle).log, "ngx_cfm: cfm_log: a line of each request to {}", safe(&path));
        let w = Box::into_raw(Box::new(Worker {
            ev: core::mem::zeroed(),
            armed: false,
            queue: Queue::new(KEEP_BYTES),
            path,
            to: None,
            away: 0,
            full: 0,
            new: false,
            stuck: None,
            set,
        }));
        (*w).ev.handler = Some(tick);
        (*w).ev.data = w as *mut c_void;
        (*w).ev.log = (*cycle).log;
        // lines that wait do not keep a worker that is shutting down alive: `exit_worker` sends them
        (*w).ev.set_cancelable(1);
        (*w).idle();
        WORKER.set(w);
    }
}

/// What still waits goes now, if the daemon takes it, or to the workers that go on.
pub fn exit_worker() {
    let Some(w) = worker() else { return };
    WORKER.set(ptr::null_mut());
    let until = Instant::now() + EXIT_WAIT;
    while !w.queue.is_empty() && Instant::now() < until {
        match w.flush() {
            0 => (),
            _ if w.away > 0 => break,
            ms => std::thread::sleep(Duration::from_millis(ms.min(FULL) as u64)),
        }
    }
    w.queue.cut();
    if !w.queue.is_empty() {
        leave(&mut w.queue);
    }
}

/// Puts the lines into the shared memory, next to those that others left: the newest that fit.
fn leave(queue: &mut Queue) {
    let mut lost = Dropped { lines: queue.lines(), cut: false };
    if let Some(c) = counts().filter(|c| !c.left.is_null()) {
        lost = queue.trim_to(LEFT_BYTES);
        c.locked(|| {
            let had = (c.left_len.load(Relaxed) as usize).min(LEFT_BYTES);
            // SAFETY: LEFT_BYTES of the zone, this process's alone while it holds the lock
            let left = unsafe { core::slice::from_raw_parts_mut(c.left, LEFT_BYTES) };
            // (nothing is there while it changes: a worker may be killed in the middle)
            c.left_len.store(0, Relaxed);
            // the older ones make room
            let over = (had + queue.len()).saturating_sub(LEFT_BYTES);
            let from = if over == 0 { 0 } else { left[over - 1..had].iter().position(|&c| c == b'\n').map_or(had, |i| over + i) };
            lost.lines += left[..from].iter().filter(|&&c| c == b'\n').count() as u64;
            left.copy_within(from..had, 0);
            let had = had - from;
            left[had..had + queue.len()].copy_from_slice(queue.rest());
            c.left_len.store((had + queue.len()) as u64, Relaxed);
        });
    }
    dropped(lost);
}

fn are_left() -> bool {
    counts().is_some_and(|c| c.left_len.load(Relaxed) > 0)
}

/// Takes what others left.
fn take_left(queue: &mut Queue) {
    let Some(c) = counts().filter(|_| are_left()) else { return };
    c.locked(|| {
        let n = (c.left_len.swap(0, Relaxed) as usize).min(LEFT_BYTES);
        if n > 0 && !c.left.is_null() {
            // SAFETY: as in `leave`
            let left = unsafe { core::slice::from_raw_parts(c.left, n) };
            queue.push(|q| q.extend_from_slice(left));
        }
    });
}

#[derive(Debug, PartialEq)]
enum Given {
    /// all of it, or as much as was asked for
    Done,
    /// the socket is full
    Full,
    /// there is no one at the other end
    Gone,
}

/// The daemon never says anything: what there is to read is the end.
fn open(to: &mut UnixStream) -> bool {
    match to.read(&mut [0; 16]) {
        Ok(0) => false,
        Ok(_) => true,
        Err(e) => matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted),
    }
}

/// Up to `most` bytes of the lines.
fn give(queue: &mut Queue, to: &mut UnixStream, most: usize) -> Given {
    if !open(to) {
        queue.cut();
        return Given::Gone;
    }
    let mut given = 0;
    while !queue.is_empty() && given < most {
        let rest = queue.rest();
        match to.write(&rest[..rest.len().min(EAGER)]) {
            Ok(n) if n > 0 => {
                given += n;
                let lines = queue.sent(n);
                if let Some(c) = counts() {
                    c.sent.fetch_add(lines, Relaxed);
                    c.sent_at.store(now(), Relaxed);
                }
            }
            // (a signal: the next tick goes on)
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Given::Full,
            _ => {
                queue.cut();
                return Given::Gone;
            }
        }
    }
    Given::Done
}

fn dropped(d: Dropped) {
    if let Some(c) = counts().filter(|_| d.lines > 0) {
        c.dropped.fetch_add(d.lines, Relaxed);
        c.dropped_at.store(now(), Relaxed);
    }
}

/// A form that was not handed over for its scan: it could not be (`failed`), or there was no policy to go by.
pub fn upload_lost(failed: bool) {
    if let Some(c) = counts() {
        let (n, at) = if failed { (&c.uploads_failed, &c.uploads_failed_at) } else { (&c.uploads_unknown, &c.uploads_unknown_at) };
        n.fetch_add(1, Relaxed);
        at.store(now(), Relaxed);
    }
}

/// `null` without `cfm_log`: nothing is counted.
pub fn uploads_status(o: &mut String) {
    let Some(c) = counts() else { return o.push_str("null") };
    let _ = write!(
        o,
        r#"{{"failed":{},"failed_at":{},"unknown":{},"unknown_at":{}}}"#,
        c.uploads_failed.load(Relaxed),
        c.uploads_failed_at.load(Relaxed),
        c.uploads_unknown.load(Relaxed),
        c.uploads_unknown_at.load(Relaxed),
    );
}

pub const SUN_PATH: usize = 108;

#[repr(C)]
struct Address {
    family: u16,
    path: [u8; SUN_PATH],
}

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    #[link_name = "connect"]
    fn connect_to(fd: c_int, address: *const Address, len: u32) -> c_int;
}

/// std's waits when the listener's queue is full; this never does.
pub fn connect(path: &[u8]) -> io::Result<UnixStream> {
    const AF_UNIX: c_int = 1;
    const STREAM_NONBLOCK_CLOEXEC: c_int = 1 | 0o4_000 | 0o2_000_000;
    let mut a = Address { family: AF_UNIX as u16, path: [0; SUN_PATH] };
    a.path[..path.len()].copy_from_slice(path);
    // SAFETY: plain system calls; the new descriptor is owned by the stream at once. The path is shorter than the array (directive)
    unsafe {
        let fd = socket(AF_UNIX, STREAM_NONBLOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = UnixStream::from_raw_fd(fd);
        if connect_to(fd, &a, (2 + path.len() + 1) as u32) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(s)
    }
}

impl Worker {
    /// Sends what the socket takes, and says when to go on (0: nothing waits).
    fn flush(&mut self) -> ngx_msec_t {
        // a connection the daemon had closed for being idle, or that ended with it: a new one
        for _ in 0..2 {
            if self.queue.is_empty() && !are_left() {
                return 0;
            }
            if self.new && self.to.as_mut().is_some_and(open) {
                self.new = false;
                self.back();
            }
            if !self.new && self.to.is_some() && are_left() {
                take_left(&mut self.queue);
                // (with those it may be too much, and some may be old)
                self.trim();
                self.drop_old();
            }
            let Some(to) = &mut self.to else {
                return match connect(&self.path) {
                    Ok(s) => {
                        (self.to, self.new) = (Some(s), true);
                        FULL
                    }
                    Err(e) => self.is_away(&e.to_string()),
                };
            };
            let waits = self.queue.len();
            match give(&mut self.queue, to, TURN) {
                Given::Done => {
                    (self.full, self.stuck) = (0, None);
                    return if self.queue.is_empty() { 0 } else { FULL };
                }
                Given::Full => {
                    self.full = (self.full * 2).clamp(FULL, TICK);
                    let since = self.stuck.filter(|_| self.queue.len() == waits).unwrap_or_else(Instant::now);
                    self.stuck = Some(since);
                    if since.elapsed() > STUCK {
                        // it is there and takes nothing: as if it were not
                        if let Some(c) = counts() {
                            c.away_at.store(now(), Relaxed);
                        }
                        self.drop_old();
                    }
                    return self.full;
                }
                Given::Gone => {
                    let new = self.new;
                    (self.to, self.new, self.stuck) = (None, false, None);
                    if new {
                        return self.is_away("it closes a new connection");
                    }
                }
            }
        }
        FULL
    }

    fn is_away(&mut self, why: &str) -> ngx_msec_t {
        if self.away == 0 {
            self.say(NGX_LOG_WARN, &format!("the daemon is not there ({why}): its lines wait, up to {KEEP_SECS} s"));
        }
        self.away = (self.away * 2).clamp(TICK, AWAY_MAX);
        if let Some(c) = counts() {
            c.away_at.store(now(), Relaxed);
        }
        self.drop_old();
        self.away
    }

    fn trim(&mut self) {
        let d = self.queue.trim();
        self.lost(d);
    }

    fn lost(&mut self, d: Dropped) {
        if d.cut {
            self.to = None;
        }
        dropped(d);
    }

    fn drop_old(&mut self) {
        let d = self.queue.expire((now() as u64).saturating_sub(KEEP_SECS));
        self.lost(d);
    }

    fn back(&mut self) {
        if self.away > 0 {
            self.drop_old();
            self.say(NGX_LOG_NOTICE, &format!("the daemon is back: {} lines waited", self.queue.lines()));
            self.away = 0;
        }
    }

    /// All workers meet it at the same time: the first says it where a node logs, the others at info.
    fn say(&self, level: u32, what: &str) {
        // SAFETY: nginx's number of this worker, set before init_process
        let level = if unsafe { ngx_worker } == 0 { level } else { NGX_LOG_INFO };
        ngx_log_error!(level, self.ev.log, "ngx_cfm: cfm_log: {}: {}", safe(&self.path), what);
    }

    fn arm(&mut self, after: ngx_msec_t) {
        if !self.armed {
            self.armed = true;
            // SAFETY: this worker's own event, in its own thread; the idle tick it may wait for is moved (nginx leaves one
            // that is due within 0.3 s of this as it is)
            unsafe { ngx_add_timer(&raw mut self.ev, after) };
        }
    }

    /// Nothing waits here: a look now and then for lines that another worker left.
    fn idle(&mut self) {
        // SAFETY: as above; this is called where the event is in no timer
        unsafe { ngx_add_timer(&raw mut self.ev, IDLE) };
    }

    fn take(&mut self, r: *mut ngx_http_request_t) {
        let live = Live { r, set: &self.set };
        let queue = &mut self.queue;
        // a line is not worth a worker
        let made = catch_unwind(AssertUnwindSafe(|| queue.push(|line| cfm_log::line(&live, line))));
        match made {
            Ok(None) => (),
            Ok(Some(tls)) => fingerprints(&live, tls),
            Err(_) => {
                self.queue.mend();
                if let Some(c) = counts() {
                    c.failed.fetch_add(1, Relaxed);
                    c.failed_at.store(now(), Relaxed);
                }
                // SAFETY: the live request's own log
                let log = unsafe { (*(*r).connection).log };
                ngx_log_error!(NGX_LOG_CRIT, log, "ngx_cfm: cfm_log: a panic: this request has no line");
            }
        }
        self.trim();
        let mut after = TICK;
        if self.queue.len() >= EAGER && self.away == 0 && self.full == 0 && self.to.is_some() && !self.new {
            after = self.flush();
        }
        if after > 0 {
            self.arm(after);
        }
    }
}

/// Whether the connection had cfm-edge's fingerprints of its ClientHello.
fn fingerprints(r: &Live, tls: Tls) {
    let Some(c) = counts() else { return };
    let count = |has: bool, seen: usize, none: usize, run: usize| {
        c.fp[if has { seen } else { none }].fetch_add(1, Relaxed);
        if has {
            c.fp[run].store(0, Relaxed);
        } else {
            c.fp[run].fetch_add(1, Relaxed);
        }
    };
    if !crate::fp::on() {
        return;
    }
    if r.var("is_panel_listener_port") == Some(b"1") {
        return count(tls.ja4, 2, 3, 7);
    }
    count(tls.ja4, 0, 1, 6);
    if r.var("server_protocol") == Some(b"HTTP/3.0") {
        count(tls.qtp, 4, 5, 8);
    }
}

unsafe extern "C" fn tick(ev: *mut ngx_event_t) {
    // SAFETY: our event, its data our Worker, in the worker's own thread
    let w = unsafe { &mut *((*ev).data as *mut Worker) };
    w.armed = false;
    match w.flush() {
        0 => w.idle(),
        ms => w.arm(ms),
    }
}

unsafe extern "C" fn phase(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: a live request in its log phase
    if let Some(w) = worker().filter(|_| unsafe { (*r).main == r }) {
        w.take(r);
    }
    Status::NGX_DECLINED.into()
}

pub fn status(o: &mut String) {
    let Some(c) = counts() else {
        return o.push_str(r#"{"state":"off"}"#);
    };
    let _ = write!(
        o,
        r#"{{"state":"on","since":{},"sent":{},"sent_at":{},"dropped":{},"dropped_at":{},"failed":{},"failed_at":{},"away_at":{}"#,
        c.since.load(Relaxed),
        c.sent.load(Relaxed),
        c.sent_at.load(Relaxed),
        c.dropped.load(Relaxed),
        c.dropped_at.load(Relaxed),
        c.failed.load(Relaxed),
        c.failed_at.load(Relaxed),
        c.away_at.load(Relaxed),
    );
    for (i, (name, n)) in FP.iter().zip(&c.fp).enumerate() {
        let _ = write!(o, r#"{}"{name}":{}"#, if i == 0 { r#","fp":{"# } else { "," }, n.load(Relaxed));
    }
    o.push_str("}}");
}

/// How many lines of one name CFM's Lua read (lua-resty-core's `ngx.header`).
const SET_COOKIES: usize = 100;

struct Live<'a> {
    r: *mut ngx_http_request_t,
    set: &'a [Option<usize>; SET.len()],
}

/// # Safety
/// `v` is null or a live request's.
unsafe fn value<'a>(v: *const ngx_http_variable_value_t) -> Option<&'a [u8]> {
    // SAFETY: as above
    unsafe {
        if v.is_null() || (*v).not_found() != 0 {
            return None;
        }
        let len = (*v).len() as usize;
        Some(if len == 0 || (*v).data.is_null() { &[] } else { core::slice::from_raw_parts((*v).data, len) })
    }
}

/// The lines of a list of headers nginx keeps, but for those it took out (a `hash` of 0).
///
/// # Safety
/// `list` is the request's own, alive for `'a`.
unsafe fn lines<'a>(list: &ngx_list_t, all: bool) -> Vec<(&'a [u8], &'a [u8])> {
    let mut v = Vec::new();
    let mut part: *const _ = &list.part;
    // SAFETY: nginx's list: parts of `nelts` elements each
    unsafe {
        while !part.is_null() {
            let elts = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts {
                let h = &*elts.add(i);
                if all || h.hash != 0 {
                    // nginx's own strings, alive with the request
                    let s = |s: &ngx_str_t| -> &'a [u8] {
                        if s.data.is_null() { &[] } else { core::slice::from_raw_parts(s.data, s.len) }
                    };
                    v.push((s(&h.key), s(&h.value)));
                }
            }
            part = (*part).next;
        }
    }
    v
}

impl Live<'_> {
    fn answer(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        // SAFETY: the live request's own list
        unsafe { lines(&(*self.r).headers_out.headers, false) }.into_iter()
    }
}

impl Request for Live<'_> {
    fn var(&self, name: &str) -> Option<&[u8]> {
        // SAFETY: a live request, in its worker's thread; nginx only reads the name. A value is in the request's pool, or
        // its own memory, or static. An index is one of this configuration's
        unsafe {
            if let Some(i) = SET.iter().position(|n| *n == name) {
                let v = (*self.r).variables.add(self.set[i]?);
                return if (*v).valid() != 0 { value(v) } else { None };
            }
            let data = name.as_ptr() as *mut u8;
            let mut s = ngx_str_t { len: name.len(), data };
            value(ngx_http_get_variable(self.r, &mut s, ngx_hash_key(data, name.len())))
        }
    }

    fn headers(&self) -> Vec<(&[u8], &[u8])> {
        // SAFETY: as above
        unsafe { lines(&(*self.r).headers_in.headers, true) }
    }

    fn set_cookies(&self) -> Vec<&[u8]> {
        self.answer().filter(|h| h.0.eq_ignore_ascii_case(b"set-cookie")).map(|h| h.1).take(SET_COOKIES).collect()
    }

    fn location(&self) -> Option<&[u8]> {
        self.answer().find(|h| h.0.eq_ignore_ascii_case(b"location")).map(|h| h.1)
    }

    fn args(&self) -> &[u8] {
        // SAFETY: as above
        unsafe { str_of(&(*self.r).args) }
    }

    fn body(&self, most: usize) -> Option<Vec<u8>> {
        // SAFETY: nginx's own body, alive with the request
        unsafe {
            let rb = (*self.r).request_body;
            if rb.is_null() || !(*rb).temp_file.is_null() {
                return None;
            }
            let mut all = Vec::new();
            let mut cl = (*rb).bufs;
            while !cl.is_null() {
                let b = (*cl).buf;
                if !b.is_null() && !(*b).pos.is_null() && (*b).last > (*b).pos {
                    let n = (*b).last.offset_from((*b).pos) as usize;
                    if all.len() + n > most {
                        return None;
                    }
                    all.extend_from_slice(core::slice::from_raw_parts((*b).pos, n));
                }
                cl = (*cl).next;
            }
            Some(all)
        }
    }

    fn unstorable(&self) -> Option<&[u8]> {
        // SAFETY: as above
        unsafe { crate::cache::unstorable(self.r) }
    }
}
