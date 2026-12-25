//! `callback=on` (NATIVE-CERTS.md, phase 4a): the native store answers a
//! handshake first, and passes it to `ssl_certificate_by_lua` whenever it
//! cannot or should not.
//!
//! The hook is a function pointer our patch adds to lua-nginx-module
//! (`patches/lua-nginx-module/0002`): its certificate callback calls it
//! before it touches the Lua. So it runs on exactly the servers the Lua
//! block covers, TCP and QUIC, and only where one is configured. 1: the
//! certificate is set, the Lua does not run. 0: passed, the Lua runs as if
//! nothing had happened (the connection's certificates are as they were).
//!
//! It never waits and reads no file. The pair is parsed and set from the
//! zone itself while this worker's slot pins the half (`cfm_certs::readers`),
//! so no copy of a private key's PEM is made; the parsed objects are kept
//! per worker (`Cache`).
//!
//! The breaker: a bug here that crashes on one certificate would kill worker
//! after worker, for every site of the node. The worker marks its slot while
//! it is in here; a mark whose process is gone is a worker that died in
//! here. The second one within CRASH_WINDOW_SECS turns the hook off in every
//! worker (`fallen`), reloads included, until a reload without `callback=on` (or a
//! new zone: a restart, a hot upgrade).
//! It does not see a crash after the hook returned (signing, sending).
//!
//! `alone=on` (phase 4b): the Lua's store sleeps, so a handshake passed gets
//! nginx's default certificate. None is passed on purpose, or because the
//! store is behind its file, or for an expired certificate (the Lua serves
//! one too), and `need` says when the Lua's store has to wake.
//!
//! `own=on` (phase 4c): no Lua at all. The callback is this module's own, set
//! on every TLS server's SSL_CTX once the configuration is read (`take_over`),
//! in place of the Lua's where a server has the block. What it cannot answer
//! gets the server's own certificate; the handshake never fails for it. Two
//! differences follow from having nothing behind it:
//! - a pair two workers died on is set aside (`fallen`) and only its names
//!   lose it; the breaker, which costs every site its certificate, opens
//!   when the deaths are not one pair's;
//! - `cfm_certs_own_v1` says whether the store can serve the node, for CFM's
//!   health probe, which then takes the edge out of the path.

use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use ngx::ffi::{ngx_http_core_srv_conf_t, ngx_http_ssl_module, ngx_http_ssl_srv_conf_t};
use ngx::http::NgxHttpCoreModule;
use ngx::http::HttpModuleMainConf;

/// A pair the hook refused is tried again after this long: one that did not
/// parse (it did at load), one OpenSSL would not set.
const REPARSE_SECS: u64 = 60;
const RESET_SECS: u64 = 600;

/// One handshake in this many is passed to the Lua on purpose, so its path
/// keeps running for real and keeps comparing the two stores (3a / 3b).
const SAMPLE: u64 = 64;
/// Parsed pairs kept per worker (3b's NATIVE_CACHE_MAX); over it a pair is
/// parsed for each handshake.
const CACHE_MAX: usize = 4096;
/// Two workers dead in the hook within this long turn it off.
const CRASH_WINDOW_SECS: u64 = 600;
/// A file not taken for this many intervals: the store is behind (5 minutes
/// at the default interval).
const BEHIND_INTERVALS: u64 = 30;
/// `alone=on`: a store empty or damaged for this many intervals, but no longer
/// than BROKEN_MAX_SECS, needs the Lua's: a load at the next tick mends most.
const BROKEN_INTERVALS: u64 = 3;
const BROKEN_MAX_SECS: u64 = 30;
/// What `cfm_certs_alone_v1` answers: not alone; the Lua's store may sleep;
/// and why it is needed (any other value is a reason to start it too).
const ALONE_OFF: c_int = 0;
const ALONE_SLEEP: c_int = 1;
const NEED_BREAKER: c_int = 2;
const NEED_EMPTY: c_int = 3;
const NEED_BAD: c_int = 4;
const NEED_SLOT: c_int = 5;
/// `own=on`: pairs set aside at once, at most; one more opens the breaker.
pub(super) const ASIDE_MAX: usize = 8;
/// `own=on`: a store empty or damaged this long cannot serve the node. A
/// damaged one is loaded again within a tick (10 s), and CFM's probe wants
/// three answers in a row (6 s) before it acts, so that load comes first.
const OWN_BROKEN_SECS: u64 = 5;
/// The version of a dump in which the daemon holds names a scan lost
/// (snapshot_hold.go in CFM): never the socket's, which the Lua has. It is
/// no sign of an old file, however long it lasts: the Lua lacks the names it
/// is there for. CFM's edge_health check L watches it.
const HELD: &[u8] = b"held-";
/// How long the Lua's word on the daemon's current version counts.
const CURRENT_SECS: u64 = 60;
/// The summary line, per worker.
const SUMMARY_SECS: u64 = 600;
/// Timings kept per summary.
const TIMINGS: usize = 256;

/// What became of a handshake; the counters' order in the summary line and
/// in `cfm_certs_callback_stats_v1`. New ones go at the end.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum Did {
    /// the native pair was set
    Set = 0,
    /// passed on purpose, 1 in SAMPLE
    Sample,
    /// no pair for the name
    Miss,
    /// the client sent no name
    NoSni,
    /// no reader slot, or a publish storm
    Busy,
    /// nothing loaded
    Empty,
    /// the current blob failed its check
    Bad,
    /// the pair does not parse, or its key is not its certificate's
    Pair,
    /// OpenSSL refused the pair (its security level)
    SetFail,
    /// the store is behind its file
    Behind,
    /// the breaker is open
    Off,
    /// the certificate's time is over: the Lua may have a newer one
    Expired,
    /// `own=on`: two workers died on this pair
    Aside,
}
const N_DID: usize = 13;
const DID_NAMES: [&str; N_DID] = [
    "set", "sample", "miss", "nosni", "busy", "empty", "bad", "pair", "set_fail", "behind", "off", "expired",
    "aside",
];

unsafe extern "C" {
    /// lua-nginx-module's pointer (patches/lua-nginx-module/0002). A build
    /// without the patch does not link.
    static mut ngx_http_lua_ssl_cert_hook: Option<unsafe extern "C" fn(*mut c_void) -> c_int>;

    fn SSL_get_servername(ssl: *const c_void, kind: c_int) -> *const c_char;
    fn SSL_CTX_set_cert_cb(ctx: *mut c_void, cb: Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>, arg: *mut c_void);
    fn SSL_certs_clear(ssl: *mut c_void);
    fn SSL_use_cert_and_key(ssl: *mut c_void, x: *mut c_void, k: *mut c_void, chain: *mut c_void, over: c_int) -> c_int;
    fn X509_get0_notAfter(x: *const c_void) -> *const c_void;
    fn X509_cmp_current_time(t: *const c_void) -> c_int;
    fn X509_check_private_key(x: *const c_void, k: *const c_void) -> c_int;
    fn OPENSSL_sk_new_null() -> *mut c_void;
    fn OPENSSL_sk_push(st: *mut c_void, p: *const c_void) -> c_int;
    fn OPENSSL_sk_pop_free(st: *mut c_void, f: unsafe extern "C" fn(*mut c_void));
}

/// A parsed pair: this process's own references, which `SSL_use_cert_and_key`
/// adds to, so dropping one never touches a live connection's.
pub(super) struct PairObj {
    x509: *mut c_void,
    pkey: *mut c_void,
    /// the certificates after the first, or null
    chain: *mut c_void,
}

impl Drop for PairObj {
    fn drop(&mut self) {
        // SAFETY: references this object owns, each freed once (null is
        // allowed by all three)
        unsafe {
            X509_free(self.x509);
            EVP_PKEY_free(self.pkey);
            OPENSSL_sk_pop_free(self.chain, X509_free);
        }
    }
}

/// Parses a pair as lua-nginx-module's `parse_pem_cert` and
/// `parse_pem_priv_key` do, and checks that the key is the certificate's.
/// Leaves nothing on OpenSSL's error queue.
pub(super) fn load_pair(cert: &[u8], key: &[u8]) -> Option<PairObj> {
    let mut o = PairObj {
        x509: ptr::null_mut(),
        pkey: ptr::null_mut(),
        chain: ptr::null_mut(),
    };
    // SAFETY: OpenSSL's documented calls on BIOs freed here; everything read
    // goes into `o` or is freed
    let ok = unsafe {
        ERR_clear_error();
        let ok = (|| {
            let bio = mem_bio(cert);
            if bio.is_null() {
                return false;
            }
            o.x509 = PEM_read_bio_X509_AUX(bio, ptr::null_mut(), Some(no_password), ptr::null_mut());
            let chain_ok = !o.x509.is_null()
                && loop {
                    let x = PEM_read_bio_X509(bio, ptr::null_mut(), Some(no_password), ptr::null_mut());
                    if x.is_null() {
                        break pem_no_start_line(ERR_peek_last_error());
                    }
                    if o.chain.is_null() {
                        o.chain = OPENSSL_sk_new_null();
                    }
                    if o.chain.is_null() || OPENSSL_sk_push(o.chain, x) <= 0 {
                        X509_free(x);
                        break false;
                    }
                };
            BIO_free(bio);
            if !chain_ok {
                return false;
            }
            let bio = mem_bio(key);
            if bio.is_null() {
                return false;
            }
            o.pkey = PEM_read_bio_PrivateKey(bio, ptr::null_mut(), Some(no_password), ptr::null_mut());
            BIO_free(bio);
            !o.pkey.is_null() && X509_check_private_key(o.x509, o.pkey) == 1
        })();
        ERR_clear_error();
        ok
    };
    ok.then_some(o)
}

type PairId = ([u8; 32], [u8; 32]);

/// The parsed pairs of this worker. A pair is named by its content, so a new
/// generation parses only what is new; its number in the blob is hashed once
/// per generation. What the generation before the last used and this one did
/// not is let go, in the timer (`trash`), never in a handshake.
#[derive(Default)]
struct Cache {
    generation: u64,
    ids: HashMap<usize, PairId>,
    /// None: does not parse, or cannot be set
    cur: HashMap<PairId, Option<PairObj>>,
    prev: HashMap<PairId, Option<PairObj>>,
    trash: Vec<HashMap<PairId, Option<PairObj>>>,
    /// when the refused pairs (None) are tried again (monotonic seconds): a
    /// refusal may have been a moment's (memory), and with `alone=on` no
    /// other store has the name
    retry_at: Option<u64>,
    /// when a pair set aside was last asked for and said so
    aside_said: Option<u64>,
}

impl Cache {
    /// A refused pair, kept so that every handshake does not parse it again.
    fn refuse(&mut self, id: PairId, after: u64) {
        self.cur.insert(id, None);
        let at = mono_secs() + after;
        self.retry_at = Some(self.retry_at.map_or(at, |t| t.min(at)));
    }

    /// In the timer: the refused pairs are forgotten once their time comes.
    fn retry(&mut self, now: u64) {
        if self.retry_at.is_some_and(|t| now >= t) {
            self.retry_at = None;
            self.cur.retain(|_, o| o.is_some());
        }
    }

    fn turn(&mut self, generation: u64) {
        if self.generation != generation {
            self.generation = generation;
            self.ids.clear();
            let old = core::mem::replace(&mut self.prev, core::mem::take(&mut self.cur));
            // a refusal is not carried over: the bytes may have been damaged
            // ones, under the id their good content had
            self.prev.retain(|_, o| o.is_some());
            if !old.is_empty() {
                self.trash.push(old);
            }
        }
    }
}

pub(super) struct Callback {
    n: u64,
    did: [u64; N_DID],
    cache: Cache,
    us: Vec<u32>,
    us_seen: u64,
    said_at: u64,
    said: u64,
    /// since when the store has not taken its file (monotonic seconds)
    behind_since: Option<u64>,
    /// the daemon's current version, when this worker's Lua last said so
    /// (`cfm_certs_callback_current_v1`), and since when the store has been
    /// at another one
    current: Vec<u8>,
    current_at: u64,
    old_since: Option<u64>,
    behind: bool,
    /// `alone=on`: since when the store has been empty or damaged, whether it
    /// was empty at this worker's start, after the first load (no waiting
    /// then), and the last answer of `need`
    broken_since: Option<u64>,
    pub(super) cold: bool,
    needed: c_int,
}

impl Callback {
    pub(super) fn new() -> Self {
        Callback {
            n: 0,
            did: [0; N_DID],
            cache: Cache::default(),
            us: Vec::with_capacity(TIMINGS),
            us_seen: 0,
            said_at: mono_secs(),
            said: 0,
            behind_since: None,
            current: Vec::new(),
            current_at: 0,
            old_since: None,
            behind: false,
            broken_since: None,
            cold: false,
            needed: ALONE_SLEEP,
        }
    }
}

/// Puts the hook in place (a worker with `callback=on`).
pub(super) fn install() {
    // SAFETY: lua-nginx-module reads the pointer in this process's only
    // thread, from its certificate callback
    unsafe { ngx_http_lua_ssl_cert_hook = Some(hook) };
}

/// The TLS servers `take_over` put the callback on, in the master; a worker
/// inherits it.
static SERVERS: AtomicUsize = AtomicUsize::new(0);

/// `own=on` in this worker's configuration, set before its store starts: it
/// counts only while there is no Worker.
pub(super) static NOT_STARTED: AtomicBool = AtomicBool::new(false);

pub(super) fn servers() -> usize {
    SERVERS.load(Ordering::Relaxed)
}

/// `own=on`: puts `own_callback` on every TLS server, from postconfiguration:
/// nginx has made each server's SSL_CTX by then, and lua-nginx-module has set
/// its callback on those with an `ssl_certificate_by_lua` block (both when
/// the servers' configurations are merged), so this one replaces it. OpenSSL
/// takes the callback along when the server name picks another server's
/// context. Not on a server whose `ssl_certificate` has variables: nginx's
/// own callback loads those, and nothing else would; nor on one without a
/// certificate (`ssl_reject_handshake`).
///
/// # Safety
/// `cf` is the http block's configuration, its servers merged.
pub(crate) unsafe fn take_over(cf: *mut ngx_conf_t) {
    // SAFETY: the configuration's own arrays and structures, all of its cycle
    unsafe {
        let log = (*cf).log;
        let (mut on, mut skipped) = (0, 0);
        if let Some(cmcf) = NgxHttpCoreModule::main_conf(&*cf) {
            let servers = cmcf.servers.elts as *const *const ngx_http_core_srv_conf_t;
            for i in 0..cmcf.servers.nelts {
                let ctx = (**servers.add(i)).ctx;
                let sscf = *(*ctx).srv_conf.add((*ptr::addr_of!(ngx_http_ssl_module)).ctx_index) as *const ngx_http_ssl_srv_conf_t;
                if sscf.is_null() || (*sscf).ssl.ctx.is_null() || (*sscf).certificates.is_null() {
                    continue;
                }
                if !(*sscf).certificate_values.is_null() {
                    skipped += 1;
                    continue;
                }
                SSL_CTX_set_cert_cb((*sscf).ssl.ctx as *mut c_void, Some(own_callback), ptr::null_mut());
                on += 1;
            }
        }
        SERVERS.store(on, Ordering::Relaxed);
        if skipped > 0 {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_shadow: own=on: {} server(s) with a variable in ssl_certificate keep nginx's own callback", skipped);
        }
        if on == 0 {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_shadow: own=on, and no TLS server to answer for");
        }
    }
}

/// OpenSSL's certificate callback with `own=on`. 1: the handshake goes on,
/// with the store's pair or the server's own certificate.
unsafe extern "C" fn own_callback(ssl: *mut c_void, _arg: *mut c_void) -> c_int {
    // SAFETY: the connection whose certificate callback is running
    unsafe { hook(ssl) };
    1
}

unsafe extern "C" fn hook(ssl: *mut c_void) -> c_int {
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() || ssl.is_null() {
        return 0;
    }
    // SAFETY: the Worker lives for the worker's whole life; the timer's
    // `&mut` is never held while a handshake runs (one thread)
    let w = unsafe { &*w };
    let t = Instant::now();
    let Ok(mut cb) = w.cb.try_borrow_mut() else {
        return 0;
    };
    // SAFETY: the handshake's SSL
    let did = unsafe { answer(w, &mut cb, ssl) };
    cb.did[did as usize] += 1;
    if did != Did::Set {
        return 0;
    }
    // the last TIMINGS of the window
    let us = u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX);
    let at = (cb.us_seen % TIMINGS as u64) as usize;
    cb.us_seen += 1;
    if at < cb.us.len() {
        cb.us[at] = us;
    } else {
        cb.us.push(us);
    }
    1
}

/// # Safety
/// `ssl` is the connection whose certificate callback is running.
unsafe fn answer(w: &Worker, cb: &mut Callback, ssl: *mut c_void) -> Did {
    // SAFETY: the zone's header, mapped for this worker's life
    let h = unsafe { &*w.header };
    if h.cb_off.load(Ordering::Acquire) != 0 {
        return Did::Off;
    }
    // SAFETY: OpenSSL's string, valid while the handshake is
    let sni = unsafe { SSL_get_servername(ssl, 0) };
    if sni.is_null() {
        return Did::NoSni;
    }
    // SAFETY: as above, NUL-terminated
    let sni = unsafe { CStr::from_ptr(sni) }.to_bytes();
    if sni.is_empty() {
        return Did::NoSni;
    }
    if !w.alone {
        if cb.behind {
            return Did::Behind;
        }
        cb.n += 1;
        if cb.n.is_multiple_of(SAMPLE) {
            return Did::Sample;
        }
    }
    let Some(slot) = w.slot else {
        return Did::Busy;
    };
    h.readers.enter(slot);
    let did = match h.readers.pin(slot, &h.state) {
        None => Did::Busy,
        // SAFETY: the word is pinned until `unpin`
        Some(state) => unsafe { set_pinned(w, h, state, slot, &mut cb.cache, sni, ssl) },
    };
    h.readers.unpin(slot);
    h.readers.leave(slot);
    did
}

/// # Safety
/// `state` is pinned in this process's slot; `ssl` as in `answer`.
unsafe fn set_pinned(w: &Worker, h: &Header, state: u64, slot: usize, cache: &mut Cache, sni: &[u8], ssl: *mut c_void) -> Did {
    // SAFETY: pinned
    let v = match unsafe { open_pinned(w, h, state) } {
        Ok(v) => v,
        Err(LOOKUP_EMPTY) => return Did::Empty,
        Err(_) => return Did::Bad,
    };
    let Some((_, _, i)) = v.lookup_match(sni) else {
        return Did::Miss;
    };
    let Some((cert, key)) = v.pair(i) else {
        // one record: the other names go on, and the check at the next tick
        // decides about the whole
        w.recheck.set(true);
        return Did::Bad;
    };
    cache.turn(rd::generation(state));
    let id = match cache.ids.get(&i) {
        Some(id) => *id,
        None => {
            let (Some(c), Some(k)) = (sha256(cert), sha256(key)) else {
                return Did::Pair;
            };
            cache.ids.insert(i, (c, k));
            (c, k)
        }
    };
    // from here to the end of `hook` a crash is this pair's
    let what = pair_word(&id);
    if is_aside(h, what) {
        let now = mono_secs();
        if cache.aside_said.is_none_or(|t| now.saturating_sub(t) >= SUMMARY_SECS) {
            cache.aside_said = Some(now);
            say(NGX_LOG_ERR, &format!("a pair two workers died on is asked for and not used: the server's own certificate answers (sni={})", safe(sni)));
        }
        return Did::Aside;
    }
    h.readers.working_on(slot, what);
    let mut spare = None;
    if !cache.cur.contains_key(&id) {
        let o = match cache.prev.remove(&id) {
            Some(o) => o,
            None => {
                let o = load_pair(cert, key);
                if o.is_none() {
                    say(NGX_LOG_WARN, &format!("a pair does not parse, or its key is not its certificate's: {} (sni={})", instead(w), safe(sni)));
                }
                o
            }
        };
        if o.is_none() {
            // it parsed at load: its bytes may be damaged since, which the
            // check at the next tick finds (and loads the file again)
            w.recheck.set(true);
            cache.refuse(id, REPARSE_SECS);
        } else if cache.cur.len() >= CACHE_MAX {
            // not kept: used for this handshake, and dropped
            spare = o;
        } else {
            cache.cur.insert(id, o);
        }
    }
    let Some(p) = spare.as_ref().or_else(|| cache.cur.get(&id).and_then(Option::as_ref)) else {
        return Did::Pair;
    };
    // SAFETY: the object's certificate; the time is part of it
    if !w.alone && unsafe { X509_cmp_current_time(X509_get0_notAfter(p.x509)) } < 0 {
        return Did::Expired;
    }
    // SAFETY: the handshake's SSL and a parsed pair
    let did = unsafe { put(ssl, p) };
    if did == Did::SetFail {
        // it rarely changes its mind: this pair is the Lua's for a while (it
        // holds nothing, so the cap does not count)
        cache.refuse(id, RESET_SECS);
        say(NGX_LOG_ERR, &format!("OpenSSL refuses a pair: {} (sni={})", instead(w), safe(sni)));
    }
    did
}

/// Sets the pair on the connection in place of the server's defaults.
///
/// # Safety
/// `ssl` as in `answer`.
unsafe fn put(ssl: *mut c_void, p: &PairObj) -> Did {
    // SAFETY: documented calls on the handshake's SSL, in its certificate
    // callback; every object set gets its own reference
    unsafe {
        // Set twice, around the clear. The first is where OpenSSL refuses a
        // pair, and it checks before it changes anything: the defaults are
        // whole for the Lua, which may have no pair for the name either.
        // Then all of them go, not only the slot of this pair's key type: a
        // default RSA certificate left next to an ECDSA pair would be served
        // to a client that prefers it. The second can only run out of memory.
        if SSL_use_cert_and_key(ssl, p.x509, p.pkey, p.chain, 1) == 1 {
            SSL_certs_clear(ssl);
            if SSL_use_cert_and_key(ssl, p.x509, p.pkey, p.chain, 1) == 1 {
                return Did::Set;
            }
        }
        ERR_clear_error();
        Did::SetFail
    }
}

fn say(level: u32, msg: &str) {
    // SAFETY: the worker's cycle log
    let log = unsafe { (*ngx::ffi::ngx_cycle).log };
    ngx_log_error!(level, log, "ngx_cfm: cfm_certs_callback: {}", msg);
}

/// Who answers a name whose pair was not used, for a log line.
fn instead(w: &Worker) -> &'static str {
    if w.own { "the server's own certificate answers" } else { "passed to the Lua" }
}

/// A pair's name in a mark and in `Header::cb_aside`: never 0 or MARK_IN.
/// Content, so a renewed pair is another one.
fn pair_word(id: &PairId) -> u64 {
    let half = |h: &[u8; 32]| u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    (half(&id.0) ^ half(&id.1).rotate_left(1)).max(rd::MARK_IN + 1)
}

/// A mark's name in `Header::cb_crash`'s high half: 1 for MARK_IN, else
/// another value, never 0 or 1.
fn short(mark: u64) -> u32 {
    if mark == rd::MARK_IN { 1 } else { ((mark >> 32) as u32).max(2) }
}

fn is_aside(h: &Header, what: u64) -> bool {
    h.cb_aside.iter().any(|a| a.load(Ordering::Acquire) == what)
}

/// Sets a pair aside. False: no room.
fn set_aside(h: &Header, what: u64) -> bool {
    is_aside(h, what) || h.cb_aside.iter().any(|a| a.compare_exchange(0, what, Ordering::AcqRel, Ordering::Acquire).is_ok())
}

/// After a publish: a pair set aside that the store no longer holds (its
/// site renewed) gives its place back, and is no longer counted.
pub(super) fn let_go(h: &Header, blob: &[u8], log: *mut ngx_log_t) {
    if h.cb_aside.iter().all(|a| a.load(Ordering::Acquire) == 0) {
        return;
    }
    let Ok(v) = BlobView::open_trusted(blob) else { return };
    let mut held = Vec::with_capacity(v.n_pairs());
    for (cert, key) in (0..v.n_pairs()).filter_map(|i| v.pair(i)) {
        // not known: all of them stay
        let (Some(c), Some(k)) = (sha256(cert), sha256(key)) else { return };
        held.push(pair_word(&(c, k)));
    }
    for a in &h.cb_aside {
        let what = a.load(Ordering::Acquire);
        if what != 0 && !held.contains(&what) && a.compare_exchange(what, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_callback: a pair set aside is no longer in the store: forgotten");
        }
    }
}

/// Counts the workers that died in the hook, and opens the breaker at the
/// second within CRASH_WINDOW_SECS. With `own`, two that died on the same
/// pair set that pair aside instead. By every worker, at its start and at
/// every tick; each mark is counted once.
pub(super) fn fallen(h: &Header, own: bool, log: *mut ngx_log_t) {
    h.readers.fallen(owner_dead, |mark| {
        // one that went in before the pair was set aside: nothing new
        if own && mark != rd::MARK_IN && is_aside(h, mark) {
            ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: cfm_certs_callback: another worker died on a pair already set aside");
            return;
        }
        // 0 is "none yet": a clock that starts there counts from 1. One swap
        // for both halves (Header::cb_crash)
        let now = mono_secs().clamp(1, u64::from(u32::MAX));
        let was = h.cb_crash.swap(u64::from(short(mark)) << 32 | now, Ordering::AcqRel);
        let (before, last) = ((was >> 32) as u32, was & u64::from(u32::MAX));
        if last != 0 && now.saturating_sub(last) <= CRASH_WINDOW_SECS {
            if own && mark != rd::MARK_IN && before == short(mark) && set_aside(h, mark) {
                ngx_log_error!(
                    NGX_LOG_ERR,
                    log,
                    "ngx_cfm: cfm_certs_callback: two workers died on the same pair within {}s: it is set aside, its names get their server's own certificate until the pair changes or own= is turned off and on again",
                    CRASH_WINDOW_SECS
                );
            } else if h.cb_off.swap(1, Ordering::AcqRel) == 0 {
                ngx_log_error!(
                    NGX_LOG_ERR,
                    log,
                    "ngx_cfm: cfm_certs_callback: OFF: two workers died in the native certificate callback within {}s; {} until callback= is turned off and on again",
                    CRASH_WINDOW_SECS,
                    if own {
                        "own=on: every name gets its server's own certificate"
                    } else {
                        "the Lua serves every certificate"
                    }
                );
            }
        } else {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_callback: a worker died in the native certificate callback; another within {}s turns it off{}",
                CRASH_WINDOW_SECS,
                if own { ", or sets their pair aside if it is the same" } else { "" }
            );
        }
    });
}

/// Whether `bad` has lasted for `after` seconds; `since` is its clock.
fn lasted(bad: bool, since: &mut Option<u64>, now: u64, after: u64) -> bool {
    if !bad {
        *since = None;
        return false;
    }
    now.saturating_sub(*since.get_or_insert(now)) >= after
}

/// Whether the daemon's current version, which this worker's Lua holds, is
/// another one than the store's: the file is old, though the store holds it
/// (the daemon could not write it; its socket answers). With the daemon down
/// nothing says what is current, and the store goes on.
fn older(w: &Worker, h: &Header, cb: &Callback, now: u64) -> bool {
    if cb.current.is_empty() || now.saturating_sub(cb.current_at) > CURRENT_SECS {
        return false;
    }
    let Some(slot) = w.slot else {
        return false;
    };
    let r = match h.readers.pin(slot, &h.state) {
        None => false,
        // SAFETY: pinned until `unpin`
        Some(state) => match unsafe { open_pinned(w, h, state) } {
            Ok(v) => v.version() != cb.current.as_slice() && !v.version().starts_with(HELD),
            Err(_) => false,
        },
    };
    h.readers.unpin(slot);
    r
}

/// The timer's part. `taken`: the store holds the file as it is now.
pub(super) fn tick(w: &Worker, h: &Header, taken: bool, now: u64, log: *mut ngx_log_t) {
    let mut cb = w.cb.borrow_mut();
    let after = (w.interval as u64 / 1000).max(1) * BEHIND_INTERVALS;
    let old = older(w, h, &cb, now);
    let cb = &mut *cb;
    let not_taken = lasted(!taken, &mut cb.behind_since, now, after);
    let old = lasted(old, &mut cb.old_since, now, after);
    let behind = not_taken || old;
    if behind != cb.behind {
        cb.behind = behind;
        if behind {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_callback: the store {} {}: {}",
                if not_taken { "has not taken" } else { "is not at the daemon's current version, which the Lua holds; no such dump came to" },
                w.shown,
                if w.alone && rd::half(h.state.load(Ordering::Acquire)) > 1 {
                    "it holds nothing (alone=on)"
                } else if w.alone {
                    "it goes on serving what it holds (alone=on)"
                } else { "the Lua serves until it does" }
            );
        } else {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_callback: the store is up to date again: it answers first");
        }
    }
    if w.alone {
        need(w, h, cb, now, log);
    }
    // here too, so a worker without handshakes lets go of old pairs: a
    // removed site's key is gone after two more versions
    if rd::half(h.state.load(Ordering::Acquire)) <= 1 {
        cb.cache.turn(cur_gen(h));
    }
    cb.cache.retry(now);
    cb.cache.trash.clear();
    if now.saturating_sub(cb.said_at) >= SUMMARY_SECS {
        cb.said_at = now;
        let total: u64 = cb.did.iter().sum();
        if total != cb.said {
            cb.said = total;
            let mut us = core::mem::take(&mut cb.us);
            us.sort_unstable();
            let at = |p: usize| us.get((us.len() * p / 100).min(us.len().saturating_sub(1))).copied().unwrap_or(0);
            let counts: Vec<String> = DID_NAMES.iter().zip(cb.did).map(|(n, c)| format!("{n}={c}")).collect();
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_callback: since start {} us={}/{} cache={}",
                counts.join(" "),
                at(50),
                at(99),
                cb.cache.cur.len()
            );
            us.clear();
            cb.us = us;
            cb.us_seen = 0;
        }
    }
}

/// How many exact names and wildcard zones the store holds, or why it answers
/// nothing (LOOKUP_EMPTY, LOOKUP_BAD_BLOB); None: cannot be told now. Never
/// inside the hook (it pins this process's one slot).
pub(super) fn names(w: &Worker, h: &Header) -> Option<Result<(usize, usize), c_int>> {
    let slot = w.slot?;
    // SAFETY: pinned until `unpin`
    let r = h.readers.pin(slot, &h.state).map(|state| unsafe { open_pinned(w, h, state) }.map(|v| (v.n_exact(), v.n_wild())));
    h.readers.unpin(slot);
    r
}

/// `alone=on`: whether the Lua's store may sleep (ALONE_SLEEP) or is needed,
/// and why. A store that is only behind its file does not need it.
fn need(w: &Worker, h: &Header, cb: &mut Callback, now: u64, log: *mut ngx_log_t) -> c_int {
    if w.own {
        return serves(w, h, cb, now, log);
    }
    let held = names(w, h);
    let broken = match held {
        // a store without one name answers nobody: as empty as no store
        Some(Err(LOOKUP_EMPTY) | Ok((0, 0))) => NEED_EMPTY,
        Some(Err(_)) => NEED_BAD,
        // not known now (no slot: said below; the store changing): not broken
        Some(Ok(_)) | None => 0,
    };
    let after = ((w.interval as u64 / 1000).max(1) * BROKEN_INTERVALS).min(BROKEN_MAX_SECS);
    let long = lasted(broken != 0, &mut cb.broken_since, now, after);
    // only a store seen to hold names ends it, not one that cannot be told now
    cb.cold &= broken != 0 || held.is_none();
    let (is, why) = if h.cb_off.load(Ordering::Acquire) != 0 {
        (NEED_BREAKER, "the breaker is open")
    } else if w.slot.is_none() {
        (NEED_SLOT, "this worker has no reader slot")
    } else if broken != 0 && (long || cb.cold) {
        (broken, if broken == NEED_EMPTY { "the store is empty" } else { "the store is damaged" })
    } else {
        (ALONE_SLEEP, "")
    };
    if is != cb.needed {
        cb.needed = is;
        if is == ALONE_SLEEP {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_callback: alone=on: the native store answers again (a Lua store that woke stays until a reload)");
        } else {
            ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: cfm_certs_callback: alone=on: the Lua's store is needed: {}", why);
        }
    }
    is
}

/// `own=on`: whether the store can serve the node (ALONE_SLEEP) or not, and
/// why (NEED_BREAKER, NEED_EMPTY, NEED_BAD). A worker without a reader slot is no reason: it
/// is one worker, and tries again for one. The clock is the zone's, so it
/// does not start again with each worker asked.
fn serves(w: &Worker, h: &Header, cb: &mut Callback, now: u64, log: *mut ngx_log_t) -> c_int {
    // a check that failed is the node's, not only of the worker that made
    // it: the load after it clears `reseed`
    let (known, broken) = if h.reseed.load(Ordering::Acquire) == RESEED_CHECK {
        (true, Some(NEED_BAD))
    } else {
        match names(w, h) {
            Some(Err(LOOKUP_EMPTY) | Ok((0, 0))) => (true, Some(NEED_EMPTY)),
            Some(Err(_)) => (true, Some(NEED_BAD)),
            Some(Ok(_)) => (true, None),
            // not known now (no slot, the store changing): no reason, and
            // the clock of the others' goes on
            None => (false, None),
        }
    };
    let long = if broken.is_some() {
        let at = match h.cb_broken_at.compare_exchange(0, now.max(1), Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => now,
            Err(at) => at,
        };
        now.saturating_sub(at) >= OWN_BROKEN_SECS
    } else {
        if known {
            h.cb_broken_at.store(0, Ordering::Release);
        }
        false
    };
    let (is, why) = if h.cb_off.load(Ordering::Acquire) != 0 {
        (NEED_BREAKER, "the breaker is open")
    } else {
        match broken {
            Some(NEED_EMPTY) if long => (NEED_EMPTY, "the store is empty"),
            Some(_) if long => (NEED_BAD, "the store is damaged"),
            _ => (ALONE_SLEEP, ""),
        }
    };
    if is != cb.needed {
        cb.needed = is;
        if is == ALONE_SLEEP {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_callback: own=on: the store serves again");
        } else {
            ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: cfm_certs_callback: own=on: the store cannot serve this node: {}", why);
        }
    }
    is
}

/// A worker's first load took nothing (`cold_start`): no waiting.
pub(super) fn broken_from_the_start(h: &Header) {
    h.cb_broken_at.store(1, Ordering::Release);
}

/// Says that this binary reads `own=` (phase 4c, NATIVE-CERTS.md), looked for
/// by the guards as the others; and, to CFM's health endpoint, whether the
/// store can serve the node: 0 `own=` is off (or outside a worker), 1 it
/// can, 2 the breaker is open, 3 it is empty, 4 damaged (3 and 4 once they
/// have lasted OWN_BROKEN_SECS, or from the start). Any other value has to
/// be read as 1: a health probe acts only on what it knows. A worker whose
/// store did not start (`init_worker`) says 4: every name gets its server's
/// own certificate there.
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_own_v1() -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: the Worker and the zone's header live for the worker's life
    unsafe {
        if w.is_null() {
            return if NOT_STARTED.load(Ordering::Relaxed) { NEED_BAD } else { ALONE_OFF };
        }
        if !(*w).own {
            return ALONE_OFF;
        }
        let w = &*w;
        let Ok(mut cb) = w.cb.try_borrow_mut() else {
            return ALONE_SLEEP;
        };
        need(w, &*w.header, &mut cb, mono_secs(), (*ngx::ffi::ngx_cycle).log)
    }
}

/// How many pairs are set aside (`own=on`; 0 without it).
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_aside_v1() -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return 0;
    }
    // SAFETY: the Worker and the zone's header live for the worker's life
    let h = unsafe { &*(*w).header };
    h.cb_aside.iter().filter(|a| a.load(Ordering::Acquire) != 0).count() as c_int
}

/// Says that this binary reads `alone=` (phase 4b, NATIVE-CERTS.md), looked
/// for by the guards as the others; and, to CFM's Lua, whether its store may
/// sleep: 0 `alone=` is off (start as ever), 1 sleep and ask again, 2 or more
/// needed: 2 the breaker is open, 3 the store is empty, 4 damaged, 5 this
/// worker has no reader slot. With `own=on` always 1: a Lua store that woke
/// would not be asked. To be asked from a timer, about once a second:
/// before every module's init_process has run it says 0.
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_alone_v1() -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: the Worker and the zone's header live for the worker's life
    unsafe {
        if w.is_null() || !(*w).alone {
            return ALONE_OFF;
        }
        let w = &*w;
        if w.own {
            return ALONE_SLEEP;
        }
        let Ok(mut cb) = w.cb.try_borrow_mut() else {
            return ALONE_SLEEP;
        };
        need(w, &*w.header, &mut cb, mono_secs(), (*ngx::ffi::ngx_cycle).log)
    }
}

/// How many exact names and wildcard zones the store holds, for the counts
/// cfm-admin shows while the Lua's store sleeps. 1: written, 0: nothing to
/// count (no store in this worker, empty, damaged, busy).
///
/// # Safety
/// `exact` and `wild` are writable. In a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_counts_v1(exact: *mut u64, wild: *mut u64) -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() || exact.is_null() || wild.is_null() {
        return 0;
    }
    // SAFETY: the Worker and the zone's header live for the worker's life
    let w = unsafe { &*w };
    // SAFETY: as above
    let Some(Ok((e, d))) = names(w, unsafe { &*w.header }) else {
        return 0;
    };
    // SAFETY: the caller's two integers
    unsafe {
        exact.write(e as u64);
        wild.write(d as u64);
    }
    1
}

/// Says that this binary reads `callback=` (phase 4a, NATIVE-CERTS.md):
/// looked for by CFM's guards and the package's downgrade guard, as
/// `cfm_certs_blob_v1`. 0 off (or outside a worker), 1 on, 2 on with the
/// breaker open: the Lua serves everything.
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_callback_v1() -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: the Worker and the zone's header live for the worker's life
    unsafe {
        if w.is_null() || !(*w).callback {
            0
        } else if (*(*w).header).cb_off.load(Ordering::Acquire) != 0 {
            2
        } else {
            1
        }
    }
}

/// CFM's Lua says, at each poll of the daemon (every 10 s) that finds it so:
/// this is the daemon's current version, and this worker holds it. The Lua
/// gets the certificates from the daemon's socket, so it has a renewal the
/// daemon could not write to the file (a full disk): a store at another
/// version for BEHIND_INTERVALS passes everything to it. To be called at
/// every such poll, not only for a new version: a report counts for
/// CURRENT_SECS. 1: heard, 0: `callback=` is off.
///
/// # Safety
/// `ver` points to `n` bytes. In a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_callback_current_v1(ver: *const u8, n: usize) -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: as above
    if w.is_null() || ver.is_null() || n == 0 || n > 256 || !unsafe { (*w).callback } {
        return 0;
    }
    // SAFETY: as above
    let Ok(mut cb) = (unsafe { (*w).cb.try_borrow_mut() }) else {
        return 0;
    };
    // SAFETY: the caller's n bytes
    let ver = unsafe { core::slice::from_raw_parts(ver, n) };
    cb.current.clear();
    cb.current.extend_from_slice(ver);
    cb.current_at = mono_secs();
    1
}

/// Copies up to `n` of this worker's counters (`Did`'s order) to `out`, and
/// returns how many this binary has; 0 without `callback=on`.
///
/// # Safety
/// `out` points to `n` writable u64. In a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_callback_stats_v1(out: *mut u64, n: usize) -> c_int {
    // SAFETY: as in `hook`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: as above
    if w.is_null() || out.is_null() || !unsafe { (*w).callback } {
        return 0;
    }
    // SAFETY: as above
    let Ok(cb) = (unsafe { (*w).cb.try_borrow() }) else {
        return 0;
    };
    for (i, c) in cb.did.iter().enumerate().take(n) {
        // SAFETY: i < n
        unsafe { out.add(i).write(*c) };
    }
    N_DID as c_int
}
