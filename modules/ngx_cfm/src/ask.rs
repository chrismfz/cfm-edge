//! `cfm_ask <socket> token=<file> [copies=<size>] [timeout=<time>];`: cfm-edge asks CFM's daemon about a request itself
//! (NATIVE-FLOW.md, step 3). CFM's `cfm_decision.lua` did. What is asked, and what is made of the answer, is `modules/cfm_flow`;
//! this is the way there and back.
//!
//! - **It never waits.** The socket is in nginx's event loop; the request is woken when the answer is there, or after `timeout` (300 ms),
//!   whatever became of it. A connection is asked one question at a time, and kept for the next. One that the daemon closed meanwhile
//!   costs nobody an answer: the question goes out once more on a new one.
//! - **Answers that let a request through are kept for 90 s**, for all workers, in shared memory of their own (`copies=`, 8 MB).
//! - **A daemon that does not answer is left alone** for 3 s after 3 questions in a row (`cfm_flow::breaker`).
//! - The daemon's token is read from the file CFM's Lua reads it from. One it refuses is read again at once: it may be a new one.
//!
//! So far `cfm.lua` says when, and what follows from it. It waits on a semaphore of lua-nginx-module's:
//!
//! ```c
//! int cfm_ask_start_v1(void *r, void *sem, uint64_t *id);
//! int cfm_ask_take_v1(uint64_t id, unsigned char *out, size_t cap, size_t *len);
//! int cfm_ask_open_v1(void);
//! int cfm_ask_compare_v1(void *r, const unsigned char *target, size_t target_len,
//!                        const unsigned char *body, size_t body_len, int kept);
//! int cfm_ask_tell_v1(const unsigned char *path, size_t path_len, const unsigned char *body, size_t body_len);
//! ```
//!
//! `start`: 0, `sem` is posted when there is an answer; 1, there is one already; -1, no `cfm_ask`, or no memory: nothing was begun. `take`,
//! once: 0 the daemon's answer, 1 a kept one, its bytes in `out`; or what went wrong: -1 no answer in time, -2 the daemon is not
//! there, -3 it is left alone just now, -4 there is no token, -5 it said something else than 200 (`len` is what), -6 what came was no answer, -7
//! no such question, or no room in `out`; -8 this worker has no connection left for it, which says nothing of the daemon: ask it another way. `open`: 1, it is left alone. `compare`: what the Lua asked and heard, next to what this
//! would have: 0 the same. It counts, and says in the log which parameters differ. `tell`: something that the
//! daemon is only told (JSON, by POST), and nobody waits for: 0, it is on its way, for 3 s at the most; -1, tell it another way. That has half of the
//! connections at the most, and says nothing of whether the daemon answers questions.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write as _;
use core::ptr;
use std::cell::Cell;
use std::io::{ErrorKind, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicI64, AtomicPtr, AtomicU64, Ordering::Relaxed};

use cfm_flow::breaker::{Breaker, Say};
use cfm_flow::copies::{self, Hash, Place, WAYS};
use cfm_flow::question::{Asn, Question, Tls, differ};
use cfm_flow::{answer, reply};
use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, NGX_OK, ngx_add_timer, ngx_close_connection, ngx_command_t, ngx_conf_t, ngx_connection_t, ngx_current_msec,
    ngx_cycle_t, ngx_del_timer, ngx_event_actions, ngx_event_t, ngx_get_connection, ngx_http_request_t, ngx_int_t, ngx_log_t, ngx_msec_t, ngx_parse_size,
    ngx_parse_time, ngx_pool_cleanup_add, ngx_shared_memory_add, ngx_shm_zone_t, ngx_shmtx_lock, ngx_shmtx_unlock, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t,
    ngx_time,
};
use ngx::{ngx_log_error, ngx_string};

use crate::flow::{self, var};
use crate::shared::{safe, sha256, str_of};
use crate::watch::{self, Held, Watch};

const TIMEOUT: ngx_msec_t = 300;
/// For what the daemon is only told: nobody waits.
const TELL: ngx_msec_t = 3_000;
/// The longest that it is told.
const TOLD_MOST: usize = 16 << 10;
/// Below the daemon's own 75 s, so that it is mostly this side that closes.
const IDLE: ngx_msec_t = 60_000;
/// Connections of a worker: those that wait for a question, and all.
const IDLE_MOST: usize = 64;
const MOST: usize = 512;
/// Of these, those that requests may wait on for the daemon to have heard something: with a daemon that hangs they would have all of them.
const MARKS: usize = MOST / 4;
/// ... and those that visitors may wait on for a scan of their upload, which takes seconds.
const SCANS: usize = MOST / 8;
const COPIES: usize = 8 << 20;
const COPIES_MIN: usize = 64 << 10;
const COPIES_MAX: usize = 256 << 20;
const MAGIC: u64 = 0x4346_4d41_534b_3031; // "CFMASK01"

/// The directive's part of the main conf.
#[repr(C)]
pub struct Conf {
    path: ngx_str_t,
    token: watch::Conf,
    timeout: ngx_msec_t,
    zone: *mut ngx_shm_zone_t,
}

impl Default for Conf {
    fn default() -> Self {
        Conf { path: ngx_str_t { len: 0, data: ptr::null_mut() }, token: Default::default(), timeout: TIMEOUT, zone: ptr::null_mut() }
    }
}

/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    let no = |why: &'static core::ffi::CStr| why.as_ptr() as *mut c_char;
    // SAFETY: as above
    unsafe {
        let c = &mut (*(conf as *mut crate::certs::MainConf)).ask;
        if !c.path.data.is_null() {
            return no(c"is duplicate");
        }
        let args = core::slice::from_raw_parts((*(*cf).args).elts as *const ngx_str_t, (*(*cf).args).nelts);
        let path = args[1];
        if str_of(&path).first() != Some(&b'/') || path.len >= crate::log::SUN_PATH {
            return no(c"needs an absolute path, short enough for a socket");
        }
        let (mut token, mut timeout, mut copies) = (None, TIMEOUT, COPIES);
        for a in &args[2..] {
            let s = str_of(a);
            let text = |rest: &[u8]| ngx_str_t { len: rest.len(), data: rest.as_ptr() as *mut u8 };
            if let Some(rest) = s.strip_prefix(b"token=").filter(|r| r.first() == Some(&b'/')) {
                token = Some(text(rest));
            } else if let Some(rest) = s.strip_prefix(b"timeout=") {
                let ms = ngx_parse_time(&mut text(rest), 0);
                if !(10..=10_000).contains(&ms) {
                    return no(c"has an invalid timeout= (10ms to 10s)");
                }
                timeout = ms as ngx_msec_t;
            } else if let Some(rest) = s.strip_prefix(b"copies=") {
                let n = ngx_parse_size(&mut text(rest));
                if n < COPIES_MIN as isize || n > COPIES_MAX as isize {
                    return no(c"has an invalid copies= (64k to 256m)");
                }
                copies = n as usize;
            } else {
                return no(c"has an unknown parameter (token=<absolute path>, copies=, timeout=)");
            }
        }
        let Some(token) = token else { return no(c"needs token=<absolute path>") };
        let places = (copies / size_of::<Place>() + 1).next_power_of_two() / 2;
        // (the pool's own pages, and the counts)
        let size = places * size_of::<Place>() / 16 * 17 + (64 << 10);
        let zone = ngx_shared_memory_add(cf, &mut ngx_string!("cfm_ask"), size, &raw mut crate::ngx_http_cfm_module as *mut c_void);
        if zone.is_null() {
            return no(c"has no memory");
        }
        *c = Conf { path, token: watch::Conf::of(token), timeout, zone };
        (*zone).init = Some(init_zone);
        PLACES.store(places as u64, Relaxed);
    }
    ptr::null_mut()
}

/// The places of the configuration being read, for `init_zone`, which the same process calls after it.
static PLACES: AtomicU64 = AtomicU64::new(0);

/// All workers', since the edge's start. A reload keeps it.
#[repr(C)]
struct Shared {
    magic: u64,
    pool: *mut ngx_slab_pool_t,
    places: *mut Place,
    n: usize,
    /// under the pool's lock, as the places
    breaker: Breaker,
    /// [`COUNTS`]
    counts: [AtomicU64; COUNTS.len()],
    silent_at: AtomicI64,
}

const COUNTS: [&str; 16] = [
    "asked", "copies", "timeout", "connect", "broken", "http", "left_alone", "no_token", "too_long", "again", "failed", "same", "differ", "full", "told", "untold",
];
const ASKED: usize = 0;
const COPY: usize = 1;
const LEFT_ALONE: usize = 6;
const NO_TOKEN: usize = 7;
const TOO_LONG: usize = 8;
const AGAIN: usize = 9;
const FAILED: usize = 10;
const SAME: usize = 11;
const DIFFER: usize = 12;
const FULL: usize = 13;
const TOLD: usize = 14;
const UNTOLD: usize = 15;

static SHARED: AtomicPtr<Shared> = AtomicPtr::new(ptr::null_mut());

fn shared() -> Option<&'static Shared> {
    // SAFETY: the zone outlives the worker's cycle; only its atomics change through this
    unsafe { SHARED.load(Relaxed).as_ref() }
}

fn count(what: usize) {
    if let Some(s) = shared() {
        s.counts[what].fetch_add(1, Relaxed);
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
        let n = PLACES.load(Relaxed) as usize;
        let s = ngx_slab_calloc(pool, size_of::<Shared>()) as *mut Shared;
        let places = ngx_slab_calloc(pool, n * size_of::<Place>()) as *mut Place;
        if s.is_null() || places.is_null() || n < WAYS {
            return Status::NGX_ERROR.into();
        }
        ((*s).pool, (*s).places, (*s).n, (*s).magic) = (pool, places, n, MAGIC);
        (*zone).data = s as *mut c_void;
    }
    Status::NGX_OK.into()
}

/// The breaker and the places, alone.
fn locked<T>(f: impl FnOnce(&mut Breaker, &mut [Place]) -> T) -> Option<T> {
    let s = SHARED.load(Relaxed);
    if s.is_null() {
        return None;
    }
    // SAFETY: the zone's own, mapped where the master made it; the lock makes them this process's alone, and nothing in `f` comes back
    // here. The master lets go of the lock of a worker that dies with it
    unsafe {
        let lock = &raw mut (*(*s).pool).mutex;
        ngx_shmtx_lock(lock);
        let got = f(&mut *(&raw mut (*s).breaker), core::slice::from_raw_parts_mut((*s).places, (*s).n));
        ngx_shmtx_unlock(lock);
        Some(got)
    }
}

/// nginx's clock, of all workers alike.
pub(crate) fn ms() -> u64 {
    // SAFETY: nginx's cached time, written by this thread
    unsafe { ptr::addr_of!(ngx_current_msec).read() as u64 }
}

/// The daemon's token, out of the Lua that CFM writes: `return "…"`, by Go's `%q`. An operator may have chosen it: any that has 32
/// visible characters.
struct Token(Vec<u8>);

impl Held for Token {
    const NAME: &'static str = "cfm_ask";

    fn open(file: Vec<u8>) -> Result<Self, String> {
        let line = file.split(|&c| c == b'\n').find_map(|l| l.trim_ascii().strip_prefix(b"return")).ok_or("no token in it")?;
        let t = line.trim_ascii().strip_prefix(b"\"").and_then(|t| t.strip_suffix(b"\"")).ok_or("no token in it")?;
        let mut token = Vec::with_capacity(t.len());
        let mut rest = t.iter();
        while let Some(&c) = rest.next() {
            token.push(match c {
                b'\\' => *rest.next().filter(|c| matches!(c, b'\\' | b'"')).ok_or("what it returns is no token")?,
                b'"' => return Err("what it returns is no token".into()),
                _ => c,
            });
        }
        if !(32..=1024).contains(&token.len()) || !token.iter().all(u8::is_ascii_graphic) {
            return Err("what it returns is no token".into());
        }
        Ok(Token(token))
    }

    fn seq(&self) -> u64 {
        0
    }

    fn written(&self) -> i64 {
        0
    }

    fn counts(&self, _: &mut String) {}
}

/// The daemon's token, the secret of the clearance's cookie; not called where there is none.
pub fn with_token(f: impl FnOnce(&[u8])) {
    // SAFETY: the worker's own, for its whole life; it is read anew by an event, not in here
    if let Some(t) = worker().and_then(|w| unsafe { (*w.token).held() }) {
        f(&t.0);
    }
}

/// How often this worker found another token.
pub fn tokens() -> u64 {
    // SAFETY: as above
    worker().map_or(0, |w| unsafe { (*w.token).loads() })
}

/// Looks at the token's file now.
///
/// # Safety
/// Not from within [`with_token`].
pub unsafe fn look_now(log: *mut ngx_log_t) {
    if let Some(w) = worker() {
        // SAFETY: as above
        unsafe { (*w.token).look_now(log) };
    }
}

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum No {
    Timeout,
    Connect,
    /// this worker's own trouble, never the daemon's
    Full,
    LeftAlone,
    NoToken,
    Http(u16),
    Broken,
}

enum State {
    Waiting,
    Is { body: Vec<u8>, kept: bool },
    Not(No),
}

/// Who waits for an answer.
#[derive(Clone, Copy, PartialEq)]
enum Waits {
    /// nobody, or nobody any more
    No,
    /// the Lua, on its semaphore
    Lua(*mut c_void),
    /// cfm-edge itself: this event of its request runs in the same round of nginx's loop (a timer of 0 ms), never from in here: what it does
    /// then may ask again
    Request(*mut ngx_event_t),
}

struct Ask {
    target: Vec<u8>,
    /// it is told this, and asked nothing
    tell: Option<Vec<u8>>,
    /// ... and a request waited for that when it began
    marks: bool,
    /// it is told this, and its answer is wanted: a scan, which may take so long
    scan: Option<ngx_msec_t>,
    /// its place was held for it ([`hold`])
    sure: bool,
    hash: Hash,
    since: u64,
    waits: Waits,
    state: State,
    /// which token it went out with, and that it went out once more with another
    token: u64,
    new_token: bool,
}

/// A place in the list of questions; its number and how often it was used are the question's id.
struct Slot {
    used: u32,
    ask: Option<Ask>,
}

struct Conn {
    c: *mut ngx_connection_t,
    /// the question's time, or the idle connection's
    ev: ngx_event_t,
    timed: bool,
    out: Vec<u8>,
    sent: usize,
    got: Vec<u8>,
    ask: Option<usize>,
    /// it answered before
    old: bool,
}

struct Worker {
    path: Vec<u8>,
    timeout: ngx_msec_t,
    token: *mut Watch<Token>,
    log: *mut ngx_log_t,
    asks: Vec<Slot>,
    free: Vec<usize>,
    idle: Vec<*mut Conn>,
    conns: Vec<*mut Conn>,
    differ_at: i64,
    /// how many of `asks` only tell, and when it was last said that one did not get there
    tells: usize,
    /// and how many of these are [`tell_first`]'s
    marks: usize,
    /// how many are [`scan`]'s, which count for none of the two
    scans: usize,
    /// places that requests hold for a question that they will ask later: nobody else has one of the last so many
    held: usize,
    /// of these, for what the daemon is to be told, and for a mark that is waited for
    held_tells: usize,
    held_marks: usize,
    untold_at: i64,
}

thread_local! {
    static WORKER: Cell<*mut Worker> = const { Cell::new(ptr::null_mut()) };
}

unsafe extern "C" {
    /// lua-nginx-module's (`ngx.semaphore`): it wakes the request from the event loop, not from in here
    fn ngx_http_lua_ffi_sema_post(sem: *mut c_void, n: c_int) -> c_int;
}

/// # Safety
/// A new worker with its live cycle and that cycle's conf.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    if c.path.data.is_null() {
        return;
    }
    // SAFETY: as above
    unsafe {
        SHARED.store((*c.zone).data as *mut Shared, Relaxed);
        let path = str_of(&c.path).to_vec();
        ngx_log_error!(NGX_LOG_INFO, (*cycle).log, "ngx_cfm: cfm_ask: questions go to {}", safe(&path));
        let w = Worker {
            path,
            timeout: c.timeout,
            token: Watch::start(cycle, &c.token),
            log: (*cycle).log,
            asks: Vec::new(),
            free: Vec::new(),
            idle: Vec::new(),
            conns: Vec::new(),
            differ_at: 0,
            tells: 0,
            marks: 0,
            scans: 0,
            held: 0,
            held_tells: 0,
            held_marks: 0,
            untold_at: 0,
        };
        WORKER.set(Box::into_raw(Box::new(w)));
    }
}

/// nginx names each connection that is still open when a worker ends.
pub fn exit_worker() {
    let w = WORKER.replace(ptr::null_mut());
    if w.is_null() {
        return;
    }
    // SAFETY: the one `init_worker` made, in its own thread; no event runs any more
    unsafe {
        for &c in &(*w).conns {
            free(c);
        }
    }
}

/// The worker's. Not kept across anything that may come back into this module: each function takes it anew.
fn worker<'a>() -> Option<&'a mut Worker> {
    // SAFETY: made in this thread, and never freed while it runs
    unsafe { WORKER.get().as_mut() }
}

/// # Safety
/// `conn` is one of this worker's, and nobody uses it after this.
unsafe fn free(conn: *mut Conn) {
    // SAFETY: as above; nginx closes the socket, and takes its events out of its lists
    unsafe {
        untime(conn);
        ngx_close_connection((*conn).c);
        drop(Box::from_raw(conn));
    }
}

/// # Safety
/// As [`free`]'s.
unsafe fn close(conn: *mut Conn) {
    if let Some(w) = worker() {
        w.idle.retain(|c| *c != conn);
        w.conns.retain(|c| *c != conn);
    }
    // SAFETY: as above
    unsafe { free(conn) }
}

/// # Safety
/// `conn` is one of this worker's.
unsafe fn untime(conn: *mut Conn) {
    // SAFETY: as above: its own event, in the timers only while `timed`
    unsafe {
        if core::mem::take(&mut (*conn).timed) {
            ngx_del_timer(&raw mut (*conn).ev);
        }
    }
}

/// # Safety
/// `conn` is one of this worker's.
unsafe fn time(conn: *mut Conn, after: ngx_msec_t) {
    // SAFETY: as above; the event stays where it is until `free`
    unsafe {
        untime(conn);
        (*conn).timed = true;
        ngx_add_timer(&raw mut (*conn).ev, after);
    }
}

/// The socket, which nginx closes.
///
/// # Safety
/// `conn` is one of this worker's.
unsafe fn socket(conn: *mut Conn) -> ManuallyDrop<UnixStream> {
    // SAFETY: as above
    ManuallyDrop::new(unsafe { UnixStream::from_raw_fd((*(*conn).c).fd as RawFd) })
}

/// A new connection, in nginx's event loop. nginx may close others to have one for it, and with them requests of its own, whose
/// questions end here (`gone`): so the worker is not held across that.
fn connect() -> Result<*mut Conn, No> {
    let (s, log) = {
        let w = worker().filter(|w| w.conns.len() < MOST).ok_or(No::Full)?;
        (crate::log::connect(&w.path).map_err(|_| No::Connect)?, w.log)
    };
    // SAFETY: a socket that does not block; nginx's connection takes it over, or it is closed here
    unsafe {
        let c = ngx_get_connection(s.as_raw_fd(), log);
        if c.is_null() {
            return Err(No::Full);
        }
        let _ = s.into_raw_fd();
        let conn = Box::into_raw(Box::new(Conn {
            c,
            ev: core::mem::zeroed(),
            timed: false,
            out: Vec::new(),
            sent: 0,
            got: Vec::new(),
            ask: None,
            old: false,
        }));
        (*conn).ev.handler = Some(timed_out);
        (*conn).ev.data = conn as *mut c_void;
        (*conn).ev.log = log;
        // one that waits for a question keeps no worker alive that is to end
        (*conn).ev.set_cancelable(1);
        (*c).data = conn as *mut c_void;
        (*(*c).read).handler = Some(readable);
        (*(*c).write).handler = Some(writable);
        (*(*c).read).log = log;
        (*(*c).write).log = log;
        let added = ptr::addr_of!(ngx_event_actions).read().add_conn.map(|add| add(c));
        if added != Some(NGX_OK as ngx_int_t) {
            free(conn);
            return Err(No::Full);
        }
        if let Some(w) = worker() {
            w.conns.push(conn);
        }
        Ok(conn)
    }
}

/// Sends question `i`, on a connection that waits for one (not if `new`) or on a new one.
fn send(i: usize, new: bool) {
    let Some(w) = worker() else { return };
    let Some(ask) = w.asks[i].ask.as_mut() else { return };
    let waited = ms().saturating_sub(ask.since) as ngx_msec_t;
    // (somebody may wait for what it is told, too)
    let most = match ask.scan {
        Some(ms) => ms,
        None if ask.tell.is_some() && ask.waits == Waits::No => TELL,
        None => w.timeout,
    };
    if waited >= most {
        return done(i, Err(No::Timeout));
    }
    // SAFETY: the worker's own, for its whole life
    let Some(token) = (unsafe { (*w.token).held() }) else { return done(i, Err(No::NoToken)) };
    // SAFETY: as above
    ask.token = unsafe { (*w.token).loads() };
    let body = ask.tell.as_deref().unwrap_or_default();
    let what = if ask.tell.is_some() { &b"POST "[..] } else { b"GET " };
    let mut out = Vec::with_capacity(ask.target.len() + body.len() + 256);
    for part in [what, &ask.target, b" HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nX-CFM-Token: ", &token.0, b"\r\n"] {
        out.extend(part);
    }
    if ask.tell.is_some() {
        out.extend(format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend(b"\r\n");
    out.extend(body);
    // (one that goes out again had its place)
    if !new && !ask.sure && w.room() <= w.held {
        return done(i, Err(No::Full));
    }
    let kept = if new { None } else { w.idle.pop() };
    let left = most - waited;
    let conn = match kept.map_or_else(connect, Ok) {
        Ok(conn) => conn,
        Err(no) => return done(i, Err(no)),
    };
    // SAFETY: one of this worker's, that nobody else uses now
    unsafe {
        ((*conn).out, (*conn).sent, (*conn).ask) = (out, 0, Some(i));
        (*conn).got.clear();
        time(conn, left);
        write(conn);
    }
}

/// # Safety
/// `conn` is one of this worker's. It may be gone after this.
unsafe fn write(conn: *mut Conn) {
    // SAFETY: as above
    unsafe {
        let mut s = socket(conn);
        while (*conn).sent < (*conn).out.len() {
            match s.write(&(&(*conn).out)[(*conn).sent..]) {
                Ok(n) if n > 0 => (*conn).sent += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => (),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                _ => return lost(conn, No::Connect),
            }
        }
    }
}

/// The connection is of no use. Its question goes out again, if the daemon can have closed it before it saw it.
///
/// # Safety
/// `conn` is one of this worker's, and is gone after this.
unsafe fn lost(conn: *mut Conn, why: No) {
    // SAFETY: as above
    unsafe {
        let (ask, old) = ((*conn).ask.take(), (*conn).old && (*conn).got.is_empty());
        close(conn);
        match ask {
            Some(i) if old && why != No::Timeout => {
                count(AGAIN);
                send(i, true);
            }
            Some(i) => done(i, Err(why)),
            None => (),
        }
    }
}

/// # Safety
/// `conn` is one of this worker's. It may be gone after this.
unsafe fn read(conn: *mut Conn) {
    // SAFETY: as above
    unsafe {
        let mut s = socket(conn);
        let mut ended = false;
        let mut buf = [0; 4096];
        while (*conn).got.len() <= 3 * reply::MOST {
            match s.read(&mut buf) {
                Ok(0) => {
                    ended = true;
                    break;
                }
                Ok(n) => (*conn).got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => (),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => {
                    ended = true;
                    break;
                }
            }
        }
        if (*conn).ask.is_none() {
            // nobody asked: it is the end, or something that is not for us
            if ended || !(*conn).got.is_empty() {
                close(conn);
            }
            return;
        }
        if ended && (*conn).got.is_empty() {
            return lost(conn, No::Broken);
        }
        match reply::read(&(*conn).got, ended) {
            Ok(None) => (),
            Err(_) => lost(conn, No::Broken),
            Ok(Some(r)) => {
                let Some(i) = (*conn).ask.take() else { return };
                let whole = (*conn).sent == (*conn).out.len();
                (*conn).got = Vec::new();
                (*conn).out = Vec::new();
                (*conn).sent = 0;
                match worker() {
                    Some(w) if r.keep && !ended && whole && w.idle.len() < IDLE_MOST => {
                        (*conn).old = true;
                        time(conn, IDLE);
                        w.idle.push(conn);
                    }
                    _ => close(conn),
                }
                done(i, Ok(r));
            }
        }
    }
}

/// What nginx calls must not unwind into it.
fn guard(log: *mut ngx_log_t, f: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        count(FAILED);
        ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: cfm_ask failed on an answer: whoever waits for it is told in {TIMEOUT} ms");
    }
}

unsafe extern "C" fn readable(ev: *mut ngx_event_t) {
    // SAFETY: nginx's event of a connection of ours
    unsafe { guard((*ev).log, || read((*((*ev).data as *mut ngx_connection_t)).data as *mut Conn)) }
}

unsafe extern "C" fn writable(ev: *mut ngx_event_t) {
    // SAFETY: as above
    unsafe { guard((*ev).log, || write((*((*ev).data as *mut ngx_connection_t)).data as *mut Conn)) }
}

unsafe extern "C" fn timed_out(ev: *mut ngx_event_t) {
    // SAFETY: our own event, its data its connection; nginx has taken it out of the timers
    unsafe {
        guard((*ev).log, || {
            let conn = (*ev).data as *mut Conn;
            (*conn).timed = false;
            lost(conn, No::Timeout);
        });
    }
}

/// Question `i` has its answer, or will have none.
fn done(i: usize, got: Result<reply::Reply, No>) {
    let Some(w) = worker() else { return };
    let Some(ask) = w.asks[i].ask.as_mut() else { return };
    let state = match got {
        Ok(r) if matches!(r.code, 401 | 403) && !ask.new_token => {
            ask.new_token = true;
            // (it may have been read again since this went out)
            // SAFETY: the worker's own; nothing of what it holds is borrowed here
            let another = unsafe {
                (*w.token).look_now(w.log);
                (*w.token).loads() != ask.token
            };
            if another {
                ngx_log_error!(NGX_LOG_WARN, w.log, "[cfm] the daemon has a new token: read, and asked again");
                return send(i, false);
            }
            if ask.scan.is_some() {
                return w.scanned(i, Err(No::Http(r.code)));
            }
            if ask.tell.is_some() {
                return w.told(i, Err(No::Http(r.code)));
            }
            State::Not(No::Http(r.code))
        }
        got if ask.scan.is_some() => {
            return w.scanned(i, got.and_then(|r| if r.code == 200 { Ok(r.body) } else { Err(No::Http(r.code)) }));
        }
        got if ask.tell.is_some() => {
            return w.told(i, got.and_then(|r| if (200..300).contains(&r.code) { Ok(()) } else { Err(No::Http(r.code)) }));
        }
        Ok(r) if r.code == 200 => {
            let keep = answer::may_keep(&r.body) == Some(true);
            let (hash, now) = (ask.hash, ms());
            let said = locked(|b, places| {
                let said = if b.quiet() { None } else { b.answered(now) };
                (said, !keep || copies::put(places, &hash, &r.body, now))
            });
            if let Some((said, fits)) = said {
                say(w.log, said);
                if !fits {
                    count(TOO_LONG);
                }
            }
            State::Is { body: r.body, kept: false }
        }
        Ok(r) => State::Not(No::Http(r.code)),
        Err(no) => State::Not(no),
    };
    if let State::Not(no) = &state {
        let of = match no {
            No::Timeout => Some(2),
            No::Connect => Some(3),
            No::Full => Some(FULL),
            No::Broken => Some(4),
            No::Http(_) => Some(5),
            No::LeftAlone => Some(LEFT_ALONE),
            No::NoToken => Some(NO_TOKEN),
        };
        of.into_iter().for_each(count);
        let now = ms();
        match no {
            No::Timeout | No::Connect => {
                if let Some(s) = shared() {
                    s.silent_at.store(ngx_time() as i64, Relaxed);
                }
                say(w.log, locked(|b, _| b.silent(now)).flatten());
            }
            No::Http(_) => say(w.log, locked(|b, _| if b.quiet() { None } else { b.answered(now) }).flatten()),
            _ => (),
        }
    }
    let waits = ask.waits;
    ask.state = state;
    if waits == Waits::No {
        w.forget(i);
    }
    wake(waits);
}

/// Whoever waits goes on, in the same round of nginx's loop.
fn wake(waits: Waits) {
    match waits {
        Waits::No => (),
        // SAFETY: the semaphore of a request that waits, or is about to: `gone` takes it out of here when that ends
        Waits::Lua(sem) => unsafe { _ = ngx_http_lua_ffi_sema_post(sem, 1) },
        // SAFETY: the same of its event; its owner takes the timer back when the request ends
        Waits::Request(ev) => unsafe {
            // (nginx leaves a timer as it is that is less than 300 ms off)
            if (*ev).timer_set() != 0 {
                ngx_del_timer(ev);
            }
            ngx_add_timer(ev, 0);
        },
    }
}

fn say(log: *mut ngx_log_t, what: Option<Say>) {
    let text = match what {
        Some(Say::Opened) => "OPEN: the cfm daemon did not answer 3 times in a row; it is left alone for 3 s at a time, and its part of the checks is left out. The WAF runs",
        Some(Say::Closed) => "CLOSED: the cfm daemon answers again",
        None => return,
    };
    ngx_log_error!(NGX_LOG_WARN, log, "[cfm] decision breaker {}", text);
}

impl Worker {
    fn room(&self) -> usize {
        self.idle.len() + MOST.saturating_sub(self.conns.len())
    }

    /// The daemon's word on an upload, or none. It says nothing of whether the daemon answers questions: a scan waits for ClamAV.
    fn scanned(&mut self, i: usize, got: Result<Vec<u8>, No>) {
        let Some(a) = &mut self.asks[i].ask else { return };
        a.state = got.map_or_else(State::Not, |body| State::Is { body, kept: false });
        let waits = a.waits;
        if waits == Waits::No {
            return self.forget(i);
        }
        wake(waits);
    }

    /// What the daemon was to hear is over.
    fn told(&mut self, i: usize, got: Result<(), No>) {
        count(if got.is_ok() { TOLD } else { UNTOLD });
        let now = ngx_time() as i64;
        if let Err(no) = got
            && now - self.untold_at >= 60
            && let Some(ask) = &self.asks[i].ask
        {
            self.untold_at = now;
            ngx_log_error!(NGX_LOG_WARN, self.log, "[cfm] the daemon was not told: {} {:?} (said once a minute)", safe(&ask.target), no);
        }
        // who waits for it takes its end with [`heard`]
        let waits = self.asks[i].ask.as_ref().map_or(Waits::No, |a| a.waits);
        if waits == Waits::No {
            return self.forget(i);
        }
        if let Some(a) = &mut self.asks[i].ask {
            a.state = got.map_or_else(State::Not, |()| State::Is { body: Vec::new(), kept: false });
        }
        wake(waits);
    }

    fn forget(&mut self, i: usize) {
        let s = &mut self.asks[i];
        if let Some(ask) = s.ask.take() {
            self.tells -= usize::from(ask.tell.is_some() && ask.scan.is_none());
            self.scans -= usize::from(ask.scan.is_some());
            self.marks -= usize::from(ask.marks);
            s.used = s.used.wrapping_add(1);
            self.free.push(i);
        }
    }

    fn add(&mut self, ask: Ask) -> (usize, u64) {
        self.tells += usize::from(ask.tell.is_some() && ask.scan.is_none());
        self.scans += usize::from(ask.scan.is_some());
        self.marks += usize::from(ask.marks);
        let i = self.free.pop().unwrap_or_else(|| {
            self.asks.push(Slot { used: 1, ask: None });
            self.asks.len() - 1
        });
        self.asks[i].ask = Some(ask);
        (i, u64::from(self.asks[i].used) << 32 | i as u64)
    }

    /// The question of an id, unless it is over.
    fn of(&self, id: u64) -> Option<usize> {
        let i = (id & u64::from(u32::MAX)) as usize;
        self.asks.get(i).filter(|s| s.ask.is_some() && u64::from(s.used) == id >> 32).map(|_| i)
    }
}

/// The request ends: nobody waits any more. The answer may still come, and be kept.
unsafe extern "C" fn gone(data: *mut c_void) {
    let Some(w) = worker() else { return };
    // SAFETY: the id `start` put there, in the request's pool, which is still whole
    let Some(i) = w.of(unsafe { *(data as *const u64) }) else { return };
    match &mut w.asks[i].ask {
        Some(a) if matches!(a.state, State::Waiting) => a.waits = Waits::No,
        _ => w.forget(i),
    }
}

/// What of a request its answer is kept under.
///
/// # Safety
/// `r` is live, in its worker's thread; what is returned is used only in this call from nginx.
unsafe fn known<'a>(r: *mut ngx_http_request_t) -> Question<'a> {
    // SAFETY: as above; the request's own strings
    unsafe {
        let s = |s: *const ngx_str_t| -> &'a [u8] { str_of(&*s) };
        let ip = s(&raw const (*(*r).connection).addr_text);
        let peer: &[u8] = var(r, "realip_remote_addr");
        let (path, args) = (s(&raw const (*r).uri), s(&raw const (*r).args));
        // (on cPanel's ports it is one of these, as `cfm_panel.lua` asks: `panel:<port>`, and an IPv6 address for a host without its brackets)
        let panel = flow::panel_of(r);
        let host: &[u8] = var(r, "host");
        Question {
            ip,
            host: if panel.is_some() { crate::panel::host(host) } else { host },
            path,
            args,
            method: s(&raw const (*r).method_name),
            scheme: var(r, "scheme"),
            scope: panel.map_or(b"web", |p| p.scope.as_bytes()),
            plain: panel.is_none() && args.is_empty() && s(&raw const (*r).unparsed_uri) == path,
            proxied: !peer.is_empty() && peer != ip,
            ..Default::default()
        }
    }
}

/// All that is asked of it, as it is now.
///
/// # Safety
/// As [`known`]'s.
unsafe fn question<'a>(r: *mut ngx_http_request_t) -> Question<'a> {
    // SAFETY: as above
    unsafe {
        let q = known(r);
        let panel = flow::panel_of(r).is_some();
        let ours = var(r, "cfm_geo_native") == b"on";
        let country: &[u8] = if ours { var(r, "cfm_geo_cc") } else { b"" };
        // through a trusted proxy the handshake is the proxy's; and of cPanel's ports the daemon was never told of one: what it makes of them (a crowd of one
        // browser) is for sites
        let tls = (!q.proxied && !panel).then(|| Tls {
            tuple: var(r, "cfm_tls_tuple"),
            ja4: var(r, "cfm_ja4"),
            ja4n: var(r, "cfm_ja4n"),
            rtt: var(r, "cfm_tls_rtt"),
            syn: var(r, "cfm_syn"),
        });
        let ua: &[u8] = var(r, "http_user_agent");
        Question {
            // (there `cfm_panel.lua` has a word for one that sent none)
            ua: if ua.is_empty() && panel && crate::panel::agent(r).is_none() { b"-" } else { ua },
            country: if country.len() == 2 && country.iter().all(u8::is_ascii_alphabetic) { country } else { b"" },
            tls,
            asn: match crate::geo::asn_of(r) {
                None => Asn::Off,
                Some(None) => Asn::Unknown,
                Some(Some((asn, build))) => Asn::Is { asn, build, decides: ours },
            },
            ..q
        }
    }
}

/// # Safety
/// As [`question`]'s; who waits lives as long as the request does.
unsafe fn start(r: *mut ngx_http_request_t, waits: Waits, sure: bool, anew: bool) -> Option<(u64, bool)> {
    let w = worker()?;
    // SAFETY: as above
    let hash: Hash = sha256(&unsafe { known(r) }.key())?[..16].try_into().ok()?;
    let now = ms();
    let (kept, open) = locked(|b, places| (if anew { None } else { copies::get(places, &hash, now) }, b.is_open(now)))?;
    let state = match kept {
        Some(body) => {
            count(COPY);
            State::Is { body, kept: true }
        }
        None if open => {
            count(LEFT_ALONE);
            State::Not(No::LeftAlone)
        }
        None => State::Waiting,
    };
    let ready = !matches!(state, State::Waiting);
    // SAFETY: as above; the pool runs it when the request ends
    let cleanup = unsafe { ngx_pool_cleanup_add((*r).pool, size_of::<u64>()) };
    if cleanup.is_null() {
        return None;
    }
    // SAFETY: as above
    let target = if ready { Vec::new() } else { unsafe { question(r) }.target() };
    let (i, id) = w.add(Ask { target, tell: None, marks: false, scan: None, sure, hash, since: now, waits, state, token: 0, new_token: false });
    // SAFETY: room for the id, in the pool
    unsafe {
        ptr::write((*cleanup).data as *mut u64, id);
        (*cleanup).handler = Some(gone);
    }
    if !ready {
        count(ASKED);
        send(i, false);
    }
    Some((id, ready))
}

/// The same question for cfm-edge itself (NATIVE-FLOW.md, step 5.4 c). Its id, and whether [`answer`] has something at once; else `ev`
/// runs when it has. None: no `cfm_ask`, or no memory. `sure`: it had its place held, and let go of it just now. `anew`: an answer that is
/// kept will not do.
///
/// # Safety
/// `r` is live, in its worker's thread; `ev` lives as long as `r`, and its timer is taken back when that ends.
pub unsafe fn ask(r: *mut ngx_http_request_t, ev: *mut ngx_event_t, sure: bool, anew: bool) -> Option<(u64, bool)> {
    // SAFETY: as above
    let (id, ready) = unsafe { start(r, Waits::Request(ev), sure, anew) }?;
    // (no place, no daemon: it was over before it began, and the event is on its way for nothing)
    let over = !ready && worker().and_then(|w| w.asks[w.of(id)?].ask.as_ref()).is_none_or(|a| !matches!(a.state, State::Waiting));
    if over {
        // SAFETY: as above
        unsafe {
            if (*ev).timer_set() != 0 {
                ngx_del_timer(ev);
            }
        }
    }
    Some((id, ready || over))
}

/// Is there a connection for one more question? Without one it is `cfm.lua`'s to ask, in its own way.
pub fn room() -> bool {
    worker().is_some_and(|w| w.room() > w.held)
}

/// The same, and it stays so: for a request that will ask when it has done what cannot be done twice. [`let_go`] once for each.
pub fn hold() -> bool {
    worker().filter(|w| w.room() > w.held).map(|w| w.held += 1).is_some()
}

pub fn let_go() {
    if let Some(w) = worker() {
        w.held = w.held.saturating_sub(1);
    }
}

/// The same for so much that the daemon is to be told, or for one mark: false, there is no room. [`let_go_told`] with the same, just before it is told.
pub fn hold_told(mark: bool, more: usize) -> bool {
    if !(if mark { can_mark() } else { can_tell(more) }) {
        return false;
    }
    if let Some(w) = worker() {
        w.held += more;
        w.held_tells += more;
        w.held_marks += usize::from(mark);
    }
    true
}

pub fn let_go_told(mark: bool, more: usize) {
    if let Some(w) = worker() {
        w.held = w.held.saturating_sub(more);
        w.held_tells = w.held_tells.saturating_sub(more);
        w.held_marks = w.held_marks.saturating_sub(usize::from(mark));
    }
}

/// How long a request waits at the most, should its answer be lost: longer than any question takes.
pub fn patience() -> ngx_msec_t {
    worker().map_or(TIMEOUT, |w| w.timeout) + 1_000
}

pub enum Got {
    /// and whether it was kept
    Answer(Vec<u8>, bool),
    /// the daemon has none: the request passes, and that is counted
    None,
    /// this worker could not ask, which says nothing of the daemon: `cfm.lua` is to
    NotAsked,
}

/// Why [`outcome`] has no answer.
pub enum Without {
    /// the daemon gave one that is an error's: it is there
    Error,
    /// there is no token to ask with
    Token,
    /// no connection is left here, which says nothing of the daemon
    Full,
    /// nobody there, too late, cut short, or it is being left alone
    Silence,
}

/// The answer to a question, once.
pub fn answer(id: u64) -> Got {
    match outcome(id) {
        Ok((body, kept)) => Got::Answer(body, kept),
        Err(Without::Full | Without::Token) => Got::NotAsked,
        Err(Without::Error | Without::Silence) => Got::None,
    }
}

/// The same, and why there is none.
pub fn outcome(id: u64) -> Result<(Vec<u8>, bool), Without> {
    let Some((w, i)) = worker().and_then(|w| w.of(id).map(|i| (w, i))) else { return Err(Without::Silence) };
    if let Some(a) = w.asks[i].ask.as_mut().filter(|a| matches!(a.state, State::Waiting)) {
        // it is still on its way, and nobody waits for it any longer
        a.waits = Waits::No;
        return Err(Without::Silence);
    }
    let state = w.asks[i].ask.as_mut().map(|a| core::mem::replace(&mut a.state, State::Waiting));
    w.forget(i);
    match state {
        Some(State::Is { body, kept }) => Ok((body, kept)),
        Some(State::Not(No::Full)) => Err(Without::Full),
        Some(State::Not(No::NoToken)) => Err(Without::Token),
        Some(State::Not(No::Http(_))) => Err(Without::Error),
        _ => Err(Without::Silence),
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the request the caller runs for, `sem` as in [`start`], `id` writable. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_ask_start_v1(r: *mut c_void, sem: *mut c_void, id: *mut u64) -> c_int {
    if r.is_null() || sem.is_null() || id.is_null() {
        return -1;
    }
    // SAFETY: as above
    match catch_unwind(AssertUnwindSafe(|| unsafe { start(r as *mut ngx_http_request_t, Waits::Lua(sem), false, false) })) {
        Ok(Some((n, ready))) => {
            // SAFETY: the caller's
            unsafe { *id = n };
            c_int::from(ready)
        }
        Ok(None) => -1,
        Err(_) => {
            count(FAILED);
            // the caller lets go of the semaphore
            for a in worker().into_iter().flat_map(|w| &mut w.asks).filter_map(|s| s.ask.as_mut()).filter(|a| a.waits == Waits::Lua(sem)) {
                a.waits = Waits::No;
            }
            -1
        }
    }
}

/// See the module's text.
///
/// # Safety
/// `out` is writable for `cap` bytes, `len` is writable. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_ask_take_v1(id: u64, out: *mut u8, cap: usize, len: *mut usize) -> c_int {
    let Some(w) = worker().filter(|_| !out.is_null() && !len.is_null()) else { return -7 };
    // SAFETY: the caller's
    unsafe { *len = 0 };
    let Some(i) = w.of(id) else { return -7 };
    if let Some(a) = w.asks[i].ask.as_mut().filter(|a| matches!(a.state, State::Waiting)) {
        // it does not wait for it any longer
        a.waits = Waits::No;
        return -1;
    }
    let state = w.asks[i].ask.as_mut().map(|a| core::mem::replace(&mut a.state, State::Waiting));
    w.forget(i);
    match state {
        Some(State::Is { body, kept }) if body.len() <= cap => {
            // SAFETY: room for it, in the caller's buffer
            unsafe {
                ptr::copy_nonoverlapping(body.as_ptr(), out, body.len());
                *len = body.len();
            }
            c_int::from(kept)
        }
        Some(State::Not(no)) => match no {
            No::Timeout => -1,
            No::Connect => -2,
            No::LeftAlone => -3,
            No::NoToken => -4,
            No::Http(code) => {
                // SAFETY: the caller's
                unsafe { *len = code.into() };
                -5
            }
            No::Broken => -6,
            No::Full => -8,
        },
        _ => -7,
    }
}

/// The daemon is told something, by cfm-edge itself; false: not even begun.
pub fn tell(path: &[u8], body: &[u8]) -> bool {
    told(path, body, usize::MAX)
}

/// Can it be told that much more, with nobody waiting for it?
pub fn can_tell(more: usize) -> bool {
    // SAFETY: the worker's own, for its whole life
    worker().is_some_and(|w| unsafe { (*w.token).held().is_some() } && w.tells + w.held_tells + more <= MOST / 2 && w.room() >= more + w.held)
}

/// May one more request wait for that ([`tell_first`])? Half of the connections stay for questions, as for what nobody waits for.
pub fn can_mark() -> bool {
    worker().is_some_and(|w| w.marks + w.held_marks < MARKS) && can_tell(1)
}

/// The daemon is told something that the client's next request needs it to know: `r` waits until it has heard, `ev` runs then, as in [`ask`]. The
/// id, and whether that is over already; [`heard`] says how. None: no `cfm_ask`, no room or no memory: it was not told.
///
/// # Safety
/// As [`ask`]'s.
pub unsafe fn tell_first(r: *mut ngx_http_request_t, ev: *mut ngx_event_t, path: &[u8], body: Vec<u8>) -> Option<(u64, bool)> {
    // SAFETY: as above
    if can_mark() { unsafe { begin(r, ev, path, body, None) } } else { None }
}

/// May one more visitor wait for a scan?
pub fn can_scan() -> bool {
    // SAFETY: the worker's own, for its whole life
    worker().is_some_and(|w| unsafe { (*w.token).held().is_some() } && w.scans < SCANS) && room()
}

/// The daemon is asked about an upload, for `ms` at the most; `r` waits as in [`ask`], and [`scanned`] has the answer.
///
/// # Safety
/// As [`ask`]'s.
pub unsafe fn scan(r: *mut ngx_http_request_t, ev: *mut ngx_event_t, body: Vec<u8>, ms: u32) -> Option<(u64, bool)> {
    // SAFETY: as above
    if can_scan() { unsafe { begin(r, ev, b"/nginx/upload/scan", body, Some(ms as ngx_msec_t)) } } else { None }
}

pub enum Scanned {
    Answer(Vec<u8>),
    /// the daemon may have the question, and what goes with it
    None,
    /// it never got it
    NotAsked,
}

/// The answer to [`scan`], once; a request that waited long enough lets go of it with this.
pub fn scanned(id: u64) -> Scanned {
    let Some((w, i)) = worker().and_then(|w| w.of(id).map(|i| (w, i))) else { return Scanned::NotAsked };
    if let Some(a) = w.asks[i].ask.as_mut().filter(|a| matches!(a.state, State::Waiting)) {
        a.waits = Waits::No;
        return Scanned::None;
    }
    let state = w.asks[i].ask.as_mut().map(|a| core::mem::replace(&mut a.state, State::Waiting));
    w.forget(i);
    match state {
        Some(State::Is { body, .. }) => Scanned::Answer(body),
        Some(State::Not(No::Full | No::NoToken | No::Connect)) => Scanned::NotAsked,
        _ => Scanned::None,
    }
}

/// # Safety
/// As [`ask`]'s.
unsafe fn begin(r: *mut ngx_http_request_t, ev: *mut ngx_event_t, path: &[u8], body: Vec<u8>, scan: Option<ngx_msec_t>) -> Option<(u64, bool)> {
    let w = worker()?;
    let (i, id) = w.add(Ask {
        target: path.to_vec(),
        tell: Some(body),
        marks: scan.is_none(),
        scan,
        sure: false,
        hash: [0; 16],
        since: ms(),
        waits: Waits::Request(ev),
        state: State::Waiting,
        token: 0,
        new_token: false,
    });
    // SAFETY: as above; the pool runs it when the request ends
    unsafe {
        let cleanup = ngx_pool_cleanup_add((*r).pool, size_of::<u64>());
        if cleanup.is_null() {
            w.forget(i);
            return None;
        }
        ptr::write((*cleanup).data as *mut u64, id);
        (*cleanup).handler = Some(gone);
        let _ = send_tell(i, id);
        let over = worker().and_then(|w| w.asks[w.of(id)?].ask.as_ref()).is_none_or(|a| !matches!(a.state, State::Waiting));
        if over && (*ev).timer_set() != 0 {
            ngx_del_timer(ev);
        }
        Some((id, over))
    }
}

/// Sends what is only told. A fault in that is counted, and its place is given back where no connection has it, whose time would end it.
fn send_tell(i: usize, id: u64) -> Result<(), ()> {
    if catch_unwind(AssertUnwindSafe(|| send(i, false))).is_ok() {
        return Ok(());
    }
    count(FAILED);
    // SAFETY: the worker's own connections
    if let Some(w) = worker().filter(|w| w.of(id).is_some() && !w.conns.iter().any(|c| unsafe { (**c).ask } == Some(i))) {
        w.forget(i);
    }
    Err(())
}

fn there(id: u64) -> Option<usize> {
    worker()?.of(id)
}

/// Has the daemon heard what [`tell_first`] had for it? Asked once; a request that waited long enough lets go of it with this.
pub fn heard(id: u64) -> bool {
    let Some((w, i)) = worker().and_then(|w| w.of(id).map(|i| (w, i))) else { return false };
    match w.asks[i].ask.as_mut() {
        Some(a) if matches!(a.state, State::Waiting) => {
            a.waits = Waits::No;
            false
        }
        a => {
            let yes = a.is_some_and(|a| matches!(a.state, State::Is { .. }));
            w.forget(i);
            yes
        }
    }
}

/// See the module's text.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_ask_open_v1() -> c_int {
    let now = ms();
    c_int::from(locked(|b, _| b.is_open(now)) == Some(true))
}

/// See the module's text.
///
/// # Safety
/// `r` is the request the caller runs for; `target` and `body` point to their bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_ask_compare_v1(
    r: *mut c_void,
    target: *const u8,
    target_len: usize,
    body: *const u8,
    body_len: usize,
    kept: c_int,
) -> c_int {
    let Some(w) = worker().filter(|_| !r.is_null() && !target.is_null() && !body.is_null()) else { return -1 };
    // SAFETY: the caller's bytes, used only in this call; as in `question`
    let found = catch_unwind(AssertUnwindSafe(|| unsafe {
        let (target, body) = (core::slice::from_raw_parts(target, target_len), core::slice::from_raw_parts(body, body_len));
        let ours = question(r as *mut ngx_http_request_t).target();
        let mut names = if ours == target { Vec::new() } else { differ(&ours, target) };
        if (answer::may_keep(body) == Some(true)) != (kept != 0) {
            names.push("(kept)".into());
        }
        names
    }));
    let Ok(names) = found else {
        count(FAILED);
        return -1;
    };
    if names.is_empty() {
        count(SAME);
        return 0;
    }
    count(DIFFER);
    let now = ngx_time() as i64;
    if w.differ_at != now {
        w.differ_at = now;
        ngx_log_error!(NGX_LOG_WARN, w.log, "[cfm] ask_differ in={}", names.join(","));
    }
    1
}

/// See the module's text.
///
/// # Safety
/// `path` and `body` point to their bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_ask_tell_v1(path: *const u8, path_len: usize, body: *const u8, body_len: usize) -> c_int {
    if path.is_null() || body.is_null() {
        return -1;
    }
    // SAFETY: the caller's bytes, copied in this call
    let (path, body) = unsafe { (core::slice::from_raw_parts(path, path_len), core::slice::from_raw_parts(body, body_len)) };
    if told(path, body, TOLD_MOST) { 0 } else { -1 }
}

/// Nobody waits for it. False: it is not on its way, and has to be told another way.
fn told(path: &[u8], body: &[u8], most: usize) -> bool {
    // SAFETY: the worker's own
    let told = catch_unwind(AssertUnwindSafe(|| unsafe {
        // (half of the connections stay for questions; and where there is no token yet, the caller has its own way)
        let w = worker().filter(|w| (*w.token).held().is_some() && w.tells + w.held_tells < MOST / 2)?;
        if body.len() > most || !path.starts_with(b"/nginx/") || !path.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        let (target, tell) = (path.to_vec(), Some(body.to_vec()));
        let (i, id) = w.add(Ask { target, tell, marks: false, scan: None, sure: false, hash: [0; 16], since: ms(), waits: Waits::No, state: State::Waiting, token: 0, new_token: false });
        if send_tell(i, id).is_err() {
            // (nobody was told that it was not told)
            return there(id).map(|_| ());
        }
        // it is over already: it never went out, and the caller tells it its way
        if there(id).is_none() {
            if let Some(s) = shared() {
                s.counts[UNTOLD].fetch_sub(1, Relaxed);
            }
            return None;
        }
        Some(())
    }));
    match told {
        Ok(t) => t.is_some(),
        Err(_) => {
            count(FAILED);
            false
        }
    }
}

/// The part of the module's status.
pub fn status(o: &mut String) {
    let Some(s) = shared() else { return o.push_str(r#"{"state":"off"}"#) };
    // SAFETY: the worker's own, for its whole life
    let token = worker().is_some_and(|w| unsafe { (*w.token).held().is_some() });
    let _ = write!(o, r#"{{"state":"on","token":{token},"open":{},"silent_at":{},"places":{}"#, cfm_ask_open_v1() == 1, s.silent_at.load(Relaxed), s.n);
    for (name, n) in COUNTS.iter().zip(&s.counts) {
        let _ = write!(o, r#","{name}":{}"#, n.load(Relaxed));
    }
    o.push('}');
}
