//! `cfm_stats;` (location): what the edge does right now, as one JSON object (NATIVE-STATUS.md). CFM's daemon reads it, for its admin
//! and its MCP. It is what no log line can say, for a line is written when a request is over: the connections, the TLS that ended
//! without a request, how loaded each worker is, and the requests that are being answered, the oldest first.
//!
//! The location answers only who sends CFM's own token (`X-CFM-Token`; `cfm_ask` reads the same file), for the clients' addresses are in it.
//!
//! What it costs a request: two pointers in a list of its worker. Nobody looks at that list unless somebody asked for
//! it (`?doing`) in the last `WANTED` seconds; then each worker writes its oldest requests into shared memory, once a second.
//! A TLS connection costs a counter at its end, and one without a request a look into a table of `CLIENTS` addresses.
//!
//! Counts start with the edge (a reload keeps them; a hot upgrade begins anew), and `since` says when that was.

use core::ffi::{c_char, c_void};
use core::fmt::Write;
use core::net::IpAddr;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicPtr, AtomicU64, Ordering::Relaxed};
use std::cell::{Cell, UnsafeCell};
use std::time::{Duration, Instant};

use ngx::core::Status;
use ngx::ffi::{
    ngx_add_timer, ngx_array_push, ngx_atomic_t, ngx_buf_t, ngx_chain_t, ngx_command_t, ngx_conf_t, ngx_connection_t, ngx_cycle, ngx_cycle_t, ngx_event_t, ngx_exiting, ngx_msec_t,
    ngx_http_discard_request_body, ngx_http_handler_pt, ngx_http_output_filter, ngx_http_phases_NGX_HTTP_POST_READ_PHASE, ngx_http_request_t,
    ngx_http_send_header, ngx_int_t, ngx_palloc, ngx_pcalloc, ngx_pool_cleanup_add, ngx_shared_memory_add, ngx_shm_zone_t, ngx_shmtx_lock,
    ngx_shmtx_unlock, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t, ngx_time, ngx_uint_t,
};
use ngx::http::{HttpModuleMainConf, NgxHttpCoreModule};

use cfm_flow::tls_clients::{self, Client, ENDS, End};

use crate::shared::{own_owner, owner_dead, str_of};
use crate::status::text;
use crate::{Module, ask, geo};

const MAGIC: u64 = 0x4346_4d53_5441_5431; // "CFMSTAT1"
const WORKERS: usize = 128;
/// The requests a worker writes down, and room for them.
const SHOWN: usize = 40;
const ROOM: usize = 12 << 10;
/// For so long after somebody asked, workers write down their requests.
const WANTED: i64 = 30;
const CLIENTS: usize = 2048;
const TOLD: usize = 30;
/// How often a worker says what it does.
const EACH: Duration = Duration::from_secs(1);
const ZONE: usize = size_of::<Shared>() + (64 << 10);

#[repr(C)]
struct Slot {
    /// whose it is: shared.rs `own_owner`; 0: nobody's
    owner: AtomicU64,
    /// it answers what it has, and takes nothing new: a worker of a configuration before
    leaving: AtomicU64,
    since: AtomicI64,
    /// when this worker last said something
    at: AtomicI64,
    used: AtomicU64,
    most: AtomicU64,
    /// requests being answered
    doing: AtomicU64,
    /// by how many ms its timer was late at the most, in the minute `minute` and the one before
    late: [AtomicU64; 2],
    minute: AtomicI64,
    /// the requests written down, under the pool's lock; `wrote`: when
    wrote: AtomicI64,
    len: AtomicU64,
    shown: UnsafeCell<[u8; ROOM]>,
}

#[repr(C)]
struct Shared {
    magic: u64,
    since: AtomicI64,
    wanted: AtomicI64,
    ends: [AtomicU64; ENDS.len()],
    pool: *mut ngx_slab_pool_t,
    /// written under the pool's lock
    clients: UnsafeCell<[Client; CLIENTS]>,
    workers: [Slot; WORKERS],
}

static SHARED: AtomicPtr<Shared> = AtomicPtr::new(ptr::null_mut());
/// Whether this process counts the TLS connections.
static COUNTED: AtomicBool = AtomicBool::new(false);
/// Whether a location of the configuration being read has `cfm_stats`: lib.rs `ANY_ON`.
pub static ANY: AtomicBool = AtomicBool::new(false);

fn shared() -> Option<&'static Shared> {
    // SAFETY: the zone outlives the worker's cycle; what is no atomic is read and written under the pool's lock
    unsafe { SHARED.load(Relaxed).as_ref() }
}

impl Shared {
    fn locked<T>(&self, f: impl FnOnce() -> T) -> T {
        // SAFETY: the zone's own pool. The master lets go of the lock of a worker that dies with it
        unsafe {
            let lock = &raw mut (*self.pool).mutex;
            ngx_shmtx_lock(lock);
            let t = f();
            ngx_shmtx_unlock(lock);
            t
        }
    }
}

fn now() -> i64 {
    ngx_time() as i64
}

/// The directive's part of the main conf.
#[repr(C)]
pub struct Conf {
    zone: *mut ngx_shm_zone_t,
}

impl Conf {
    /// Whether the configuration has the directive.
    pub fn on(&self) -> bool {
        !self.zone.is_null()
    }
}

impl Default for Conf {
    fn default() -> Self {
        Conf { zone: ptr::null_mut() }
    }
}

/// `cfm_stats;`
///
/// # Safety
/// nginx calls it with the configuration being parsed, in a location.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, _conf: *mut c_void) -> *mut c_char {
    let no = |why: &'static core::ffi::CStr| why.as_ptr() as *mut c_char;
    // SAFETY: as above
    unsafe {
        let (Some(m), Some(core)) = (Module::main_conf_mut(&*cf), <NgxHttpCoreModule as ngx::http::HttpModuleLocationConf>::location_conf_mut(&*cf)) else {
            return no(c"has no configuration");
        };
        if m.stats.zone.is_null() {
            let mut name = ngx::ngx_string!("cfm_stats");
            m.stats.zone = ngx_shared_memory_add(cf, &mut name, ZONE, &raw mut crate::ngx_http_cfm_module as *mut c_void);
            if m.stats.zone.is_null() {
                return no(c"has no memory");
            }
            (*m.stats.zone).init = Some(init_zone);
        }
        core.handler = Some(answer);
        ANY.store(true, Relaxed);
        ptr::null_mut()
    }
}

/// In the master. It never fails: without the zone nothing is counted, and the location says so.
unsafe extern "C" fn init_zone(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        if !data.is_null() && (*(data as *const Shared)).magic == MAGIC {
            (*zone).data = data;
            return Status::NGX_OK.into();
        }
        let pool = (*zone).shm.addr as *mut ngx_slab_pool_t;
        // (zeroed: every count is 0, and no slot is anyone's)
        let s = ngx_slab_calloc(pool, size_of::<Shared>()) as *mut Shared;
        if !s.is_null() && s.is_aligned() {
            (*s).magic = MAGIC;
            (*s).since.store(now(), Relaxed);
            (*s).pool = pool;
        }
        (*zone).data = s as *mut c_void;
        Status::NGX_OK.into()
    }
}

/// Where the configuration has the directive. False: no memory.
///
/// # Safety
/// `cf` is the http block being finished.
pub unsafe fn install(cf: *mut ngx_conf_t) -> bool {
    if !ANY.load(Relaxed) {
        return true;
    }
    // SAFETY: as above
    unsafe {
        let Some(core) = NgxHttpCoreModule::main_conf_mut(&*cf) else { return false };
        let h = ngx_array_push(&mut core.phases[ngx_http_phases_NGX_HTTP_POST_READ_PHASE as usize].handlers) as *mut ngx_http_handler_pt;
        if h.is_null() {
            return false;
        }
        *h = Some(begins);
        true
    }
}

// ── The requests being answered ──────────────────────────────────────────

/// One in its worker's list, in the request's own pool.
struct Doing {
    r: *mut ngx_http_request_t,
    prev: *mut Doing,
    next: *mut Doing,
}

const _: () = assert!(align_of::<Doing>() <= 8);

struct Worker {
    ev: ngx_event_t,
    /// the oldest and the newest
    first: *mut Doing,
    last: *mut Doing,
    n: u64,
    /// none: every place is a live worker's
    slot: Option<&'static Slot>,
    /// how often the timer ran without one
    without: u32,
    /// when the timer was to run
    due: Instant,
}

thread_local! {
    static WORKER: Cell<*mut Worker> = const { Cell::new(ptr::null_mut()) };
}

fn worker() -> Option<&'static mut Worker> {
    // SAFETY: there for the process's life, and one thread's; nothing below runs inside another of its calls
    unsafe { WORKER.get().as_mut() }
}

unsafe extern "C" fn begins(r: *mut ngx_http_request_t) -> ngx_int_t {
    let on = Status::NGX_DECLINED.into();
    let Some(w) = worker() else { return on };
    // SAFETY: a live request in its worker; the node and the cleanup are in its pool, and the cleanup takes the node out of the list
    // before that is gone
    unsafe {
        if (*r).main != r {
            return on;
        }
        let d = ngx_palloc((*r).pool, size_of::<Doing>()) as *mut Doing;
        let c = ngx_pool_cleanup_add((*r).pool, 0);
        if d.is_null() || c.is_null() {
            return on;
        }
        d.write(Doing { r, prev: w.last, next: ptr::null_mut() });
        match w.last.as_mut() {
            Some(l) => l.next = d,
            None => w.first = d,
        }
        w.last = d;
        w.n += 1;
        (*c).handler = Some(ends);
        (*c).data = d as *mut c_void;
    }
    on
}

unsafe extern "C" fn ends(data: *mut c_void) {
    let Some(w) = worker() else { return };
    // SAFETY: `begins`'s node, once
    unsafe {
        let Doing { prev, next, .. } = (data as *mut Doing).read();
        match prev.as_mut() {
            Some(p) => p.next = next,
            None => w.first = next,
        }
        match next.as_mut() {
            Some(n) => n.prev = prev,
            None => w.last = prev,
        }
        w.n -= 1;
    }
}

/// What a request waits for: its own body, the edge (CFM's Lua, its daemon), the site, or, once the answer has begun, the
/// rest of that and the visitor who takes it.
///
/// # Safety
/// A live request.
unsafe fn state(r: *mut ngx_http_request_t) -> &'static str {
    // SAFETY: plain fields of it
    unsafe {
        if (*r).request_body.as_ref().is_some_and(|b| b.rest > 0) {
            return "reading";
        }
        match (*r).upstream.as_ref() {
            Some(u) if u.headers_in.status_n == 0 => "origin",
            None if (*r).headers_out.status == 0 => "edge",
            _ => "sending",
        }
    }
}

/// `{"ip":…,"host":…,"method":…,"path":…,"since":…,"state":…}`, without the query: that may hold what is the visitor's alone.
///
/// # Safety
/// As `state`.
unsafe fn put(r: *mut ngx_http_request_t, o: &mut String) {
    let some = |b: &[u8], n: usize| String::from_utf8_lossy(&b[..b.len().min(n)]).into_owned();
    // SAFETY: as above
    unsafe {
        let ip = geo::peer((*r).connection).map_or(String::new(), |ip| ip.to_canonical().to_string());
        let _ = write!(o, r#"{{"ip":"{ip}","host":"#);
        let host = (*r).headers_in.server;
        text(o, &some(str_of(&host), 100));
        o.push_str(r#","method":"#);
        text(o, &some(str_of(&(*r).method_name), 12));
        o.push_str(r#","path":"#);
        text(o, &some(str_of(&(*r).uri), 120));
        let _ = write!(o, r#","since":{},"state":"{}"}}"#, (*r).start_sec, state(r));
    }
}

// ── A worker ─────────────────────────────────────────────────────────────

/// A place in the shared memory for this worker: one whose worker is gone. A worker of the configuration before keeps its own until
/// it has answered what it has.
fn slot(s: &'static Shared) -> Option<&'static Slot> {
    let me = own_owner();
    if me == 0 {
        return None;
    }
    s.locked(|| {
        let w = s.workers.iter().find(|w| w.gone())?;
        for a in [&w.leaving, &w.used, &w.most, &w.doing, &w.len, &w.late[0], &w.late[1]] {
            a.store(0, Relaxed);
        }
        w.wrote.store(0, Relaxed);
        w.since.store(now(), Relaxed);
        w.at.store(now(), Relaxed);
        w.owner.store(me, Relaxed);
        Some(w)
    })
}

impl Slot {
    /// Whether `shown` is what it does now, or, where it is held up, did last.
    fn told(&self) -> bool {
        self.wrote.load(Relaxed) + 1 >= self.at.load(Relaxed)
    }

    fn gone(&self) -> bool {
        let owner = self.owner.load(Relaxed);
        owner == 0 || owner_dead(owner)
    }
}

/// From the module's exit_process.
pub fn exit_worker() {
    if let Some(w) = worker().and_then(|w| w.slot.take()) {
        w.owner.store(0, Relaxed);
    }
}

/// # Safety
/// A new worker with its live cycle and that cycle's conf.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    if c.zone.is_null() {
        return;
    }
    // SAFETY: as above
    SHARED.store(unsafe { (*c.zone).data } as *mut Shared, Relaxed);
    let Some(s) = shared() else { return };
    // SAFETY: an event of zeroes is one that nothing was done with; it lives as long as the process
    unsafe {
        let w = Box::into_raw(Box::new(Worker { ev: core::mem::zeroed(), first: ptr::null_mut(), last: ptr::null_mut(), n: 0, slot: slot(s), without: 0, due: Instant::now() + EACH }));
        (*w).ev.handler = Some(tick);
        (*w).ev.data = w as *mut c_void;
        (*w).ev.log = (*cycle).log;
        // it does not keep a worker that is shutting down alive
        (*w).ev.set_cancelable(1);
        ngx_add_timer(&raw mut (*w).ev, EACH.as_millis() as ngx_msec_t);
        WORKER.set(w);
    }
    if let Some(w) = worker() {
        // SAFETY: as above
        say(w, 0, unsafe { &*cycle });
    }
}

unsafe extern "C" fn tick(ev: *mut ngx_event_t) {
    let Some(w) = worker() else { return };
    let at = Instant::now();
    // SAFETY: the worker's live cycle
    say(w, at.saturating_duration_since(w.due).as_millis() as u64, unsafe { &*ngx_cycle.cast::<ngx_cycle_t>() });
    w.due = Instant::now() + EACH;
    // SAFETY: our own event, in no timer now
    unsafe { ngx_add_timer(ev, EACH.as_millis() as ngx_msec_t) };
}

/// `late`: by how many ms the timer was. What keeps a worker from its timer keeps it from every visitor.
fn say(w: &mut Worker, late: u64, c: &ngx_cycle_t) {
    let Some(s) = shared() else { return };
    let now = now();
    if w.slot.is_none() {
        w.without += 1;
        if w.without % 10 == 0 {
            w.slot = slot(s);
        }
    }
    let Some(my) = w.slot else { return };
    let minute = now / 60;
    if my.minute.swap(minute, Relaxed) != minute {
        my.late[1].store(my.late[0].swap(0, Relaxed), Relaxed);
    }
    my.late[0].fetch_max(late, Relaxed);
    my.most.store(c.connection_n as u64, Relaxed);
    my.used.store((c.connection_n as u64).saturating_sub(c.free_connection_n as u64), Relaxed);
    my.doing.store(w.n, Relaxed);
    // SAFETY: nginx's word on this process
    my.leaving.store(u64::from(unsafe { ngx_exiting } != 0), Relaxed);
    my.at.store(now, Relaxed);
    if now - s.wanted.load(Relaxed) > WANTED {
        return;
    }
    let mut o = String::new();
    let mut d = w.first;
    for _ in 0..SHOWN {
        // SAFETY: the list holds live requests only
        let Some(x) = (unsafe { d.as_ref() }) else { break };
        let before = o.len();
        if before > 0 {
            o.push(',');
        }
        // SAFETY: as above
        unsafe { put(x.r, &mut o) };
        if o.len() > ROOM {
            o.truncate(before);
            break;
        }
        d = x.next;
    }
    s.locked(|| {
        // SAFETY: this worker's own place, under the lock; it holds ROOM bytes
        unsafe { ptr::copy_nonoverlapping(o.as_ptr(), my.shown.get().cast::<u8>(), o.len()) };
        my.len.store(o.len() as u64, Relaxed);
        my.wrote.store(now, Relaxed);
    });
}

// ── The TLS of clients ───────────────────────────────────────────────────

/// fp.rs says whether it has the hook.
pub fn counted(on: bool) {
    COUNTED.store(on, Relaxed);
}

/// Called by fp.rs where the TLS of a connection ends, once.
///
/// # Safety
/// `c` is a client's live connection.
pub unsafe fn tls_ended(c: *mut ngx_connection_t, ok: bool, requests: ngx_uint_t) {
    let Some(s) = shared() else { return };
    let end = match (ok, requests) {
        (false, _) => End::Failed,
        (_, 0) => End::Idle,
        _ => End::Used,
    };
    s.ends[end as usize].fetch_add(1, Relaxed);
    // SAFETY: as above
    let Some(ip) = (unsafe { geo::peer(c) }) else { return };
    let (key, now) = (tls_clients::key(ip), now());
    // SAFETY: the table, for as long as the zone is there
    // (a client that only ever asks is not looked for under the lock: most are such)
    if matches!(end, End::Used) && !unsafe { tls_clients::known(s.clients.get().cast(), CLIENTS, &key) } {
        return;
    }
    // SAFETY: the table, this process's alone under the lock
    s.locked(|| tls_clients::count(unsafe { &mut *s.clients.get() }, &key, end, now));
}

// ── The answer ───────────────────────────────────────────────────────────

unsafe extern "C" {
    static ngx_stat_accepted: *mut ngx_atomic_t;
    static ngx_stat_handled: *mut ngx_atomic_t;
    static ngx_stat_requests: *mut ngx_atomic_t;
    static ngx_stat_active: *mut ngx_atomic_t;
    static ngx_stat_reading: *mut ngx_atomic_t;
    static ngx_stat_writing: *mut ngx_atomic_t;
    static ngx_stat_waiting: *mut ngx_atomic_t;
}

fn json(s: &Shared) -> String {
    let now = now();
    let mut o = String::with_capacity(8192);
    let _ = write!(o, r#"{{"v":1,"now":{now},"since":{},"conn":{{"#, s.since.load(Relaxed));
    // SAFETY: nginx's own counters (`ngx_http_stub_status_module` is in the build), atomics of its shared memory
    let n = unsafe {
        [("active", ngx_stat_active), ("reading", ngx_stat_reading), ("writing", ngx_stat_writing), ("waiting", ngx_stat_waiting),
         ("accepted", ngx_stat_accepted), ("handled", ngx_stat_handled), ("requests", ngx_stat_requests)]
            .map(|(name, p)| (name, (p as *const u64).read_volatile()))
    };
    for (i, (name, n)) in n.iter().enumerate() {
        let _ = write!(o, r#"{}"{name}":{n}"#, if i == 0 { "" } else { "," });
    }
    let _ = write!(o, r#"}},"tls":{{"counted":{}"#, COUNTED.load(Relaxed));
    for (name, n) in ENDS.iter().zip(&s.ends) {
        let _ = write!(o, r#","{name}":{}"#, n.load(Relaxed));
    }
    o.push_str(r#"},"tls_clients":["#);
    // SAFETY: the table, read under the lock
    let clients = s.locked(|| unsafe { (*s.clients.get()).to_vec() });
    for (i, c) in tls_clients::worst(&clients, now, TOLD).iter().enumerate() {
        let net = if c.net { "/64" } else { "" };
        let _ = write!(o, r#"{}{{"ip":"{}{net}""#, if i == 0 { "" } else { "," }, IpAddr::V6(c.ip).to_canonical());
        for (name, n) in ENDS.iter().zip(&c.ends) {
            let _ = write!(o, r#","{name}":{n}"#);
        }
        let _ = write!(o, r#","last":{}}}"#, c.last);
    }
    o.push_str(r#"],"workers":["#);
    let live: Vec<&Slot> = s.workers.iter().filter(|w| !w.gone()).collect();
    for (i, w) in live.iter().enumerate() {
        // (one that is held up right now does not say so itself: it says nothing)
        let silent = (now - w.at.load(Relaxed) - 2).max(0) as u64 * 1000;
        let late = w.late[0].load(Relaxed).max(w.late[1].load(Relaxed)).max(silent);
        let _ = write!(o, r#"{}{{"pid":{},"since":{},"at":{},"conn":{},"conn_max":{},"doing":{},"leaving":{},"told":{},"late_ms":{late}}}"#, if i == 0 { "" } else { "," },
            cfm_certs::readers::owner_pid(w.owner.load(Relaxed)), w.since.load(Relaxed), w.at.load(Relaxed), w.used.load(Relaxed), w.most.load(Relaxed), w.doing.load(Relaxed), w.leaving.load(Relaxed) != 0, w.told());
    }
    // null: nobody had asked, so the workers have not written them down yet
    o.push_str(r#"],"doing":"#);
    let wrote: Vec<String> = s.locked(|| {
        // (with the last it said; what one that is held up wrote before still stands)
        live.iter().filter(|w| w.told()).map(|w| {
            let n = (w.len.load(Relaxed) as usize).min(ROOM);
            // SAFETY: written by its worker under the same lock
            String::from_utf8_lossy(unsafe { core::slice::from_raw_parts(w.shown.get().cast::<u8>(), n) }).into_owned()
        }).collect()
    });
    if wrote.is_empty() && !live.is_empty() {
        o.push_str("null");
    } else {
        let _ = write!(o, "[{}]", wrote.iter().filter(|w| !w.is_empty()).map(|w| &w[..]).collect::<Vec<_>>().join(","));
    }
    o.push_str(r#","flow":"#);
    crate::flow::status(&mut o);
    o.push_str(r#","ask":"#);
    crate::ask::status(&mut o);
    o.push_str(r#","zones":["#);
    zones(&mut o);
    o.push_str("]}\n");
    o
}

/// The shared memory of the edge: of each zone its size, and how much of it is in whole free pages.
fn zones(o: &mut String) {
    // SAFETY: the live cycle's list of zones, and the slab pool at the start of each; `pfree` is one word
    unsafe {
        let mut part = &raw const (*ngx_cycle.cast::<ngx_cycle_t>()).shared_memory.part;
        let mut first = true;
        while let Some(p) = part.as_ref() {
            for z in core::slice::from_raw_parts(p.elts as *const ngx_shm_zone_t, if p.elts.is_null() { 0 } else { p.nelts }) {
                let pool = z.shm.addr as *const ngx_slab_pool_t;
                if pool.is_null() {
                    continue;
                }
                o.push_str(if first { r#"{"name":"# } else { r#",{"name":"# });
                first = false;
                text(o, &String::from_utf8_lossy(str_of(&z.shm.name)));
                let _ = write!(o, r#","size":{},"free":{}}}"#, z.shm.size, (&raw const (*pool).pfree).read_volatile() * 4096);
            }
            part = p.next;
        }
    }
}

/// Whether the request has the daemon's token. None: this worker has none to compare it with.
///
/// # Safety
/// A live request.
unsafe fn allowed(r: *mut ngx_http_request_t) -> Option<bool> {
    // SAFETY: as above
    let sent = unsafe { crate::waf::headers(r) };
    let sent = sent.iter().find(|(k, _)| k.eq_ignore_ascii_case(b"x-cfm-token")).map_or(&b""[..], |(_, v)| v);
    let mut ok = None;
    // (every byte of both is looked at, whatever they are)
    ask::with_token(|t| ok = Some(t.len() == sent.len() && t.iter().zip(sent).fold(0, |d, (a, b)| d | (a ^ b)) == 0));
    ok
}

unsafe extern "C" fn answer(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: a live request that nginx wants answered
    unsafe {
        let rc = ngx_http_discard_request_body(r);
        if rc != Status::NGX_OK.into() {
            return rc;
        }
        match allowed(r) {
            Some(true) => (),
            Some(false) => return 403,
            None => return 503,
        }
        let Some(s) = shared() else { return 503 };
        // (the daemon reads the rest every few seconds: that alone makes no worker write lists)
        if str_of(&(*r).args) == b"doing" {
            s.wanted.store(now(), Relaxed);
        }
        let o = json(s);
        let pool = (*r).pool;
        let (text, b, chain) = (ngx_palloc(pool, o.len()) as *mut u8, ngx_pcalloc(pool, size_of::<ngx_buf_t>()) as *mut ngx_buf_t, ngx_palloc(pool, size_of::<ngx_chain_t>()) as *mut ngx_chain_t);
        if text.is_null() || b.is_null() || chain.is_null() {
            return 500;
        }
        ptr::copy_nonoverlapping(o.as_ptr(), text, o.len());
        (*b).pos = text;
        (*b).last = text.add(o.len());
        (*b).set_memory(1);
        (*b).set_last_buf(1);
        chain.write(ngx_chain_t { buf: b, next: ptr::null_mut() });
        let out = &mut (*r).headers_out;
        out.status = 200;
        out.content_length_n = o.len() as _;
        let kind: ngx_str_t = ngx::ngx_string!("application/json");
        out.content_type_len = kind.len;
        out.content_type = kind;
        let rc = ngx_http_send_header(r);
        // (by the name: `header_only` is one of the request's bits, which the bindings misplace, CLAUDE.md)
        if rc == Status::NGX_ERROR.into() || rc > Status::NGX_OK.into() || str_of(&(*r).method_name) == b"HEAD" {
            return rc;
        }
        ngx_http_output_filter(r, chain)
    }
}
