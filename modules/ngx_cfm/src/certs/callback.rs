//! `own=on` (NATIVE-CERTS.md, phase 4c): the native store answers every
//! handshake. The certificate callback is this module's own, set on every TLS
//! server's SSL_CTX once the configuration is read (`take_over`), in place of
//! the Lua's where a server has an `ssl_certificate_by_lua` block. TCP and QUIC.
//! Nothing is behind it: what it cannot answer gets the server's own
//! certificate, and the handshake never fails for it.
//!
//! It never waits and reads no file. The pair is parsed and set from the
//! zone itself while this worker's slot pins the half (`cfm_certs::readers`),
//! so no copy of a private key's PEM is made; the parsed objects are kept
//! per worker (`Cache`). An expired certificate is served: no store has a
//! newer one.
//!
//! The breaker: a bug here that crashes on one certificate would kill worker
//! after worker, for every site of the node. The worker marks its slot while
//! it is in here; a mark whose process is gone is a worker that died in
//! here. Two within CRASH_WINDOW_SECS on the same pair set that pair aside
//! (`fallen`), and only its names lose it. Two that are not one pair's open
//! the breaker, which costs every site its certificate: no worker answers any
//! more, reloads included, until a reload without `own=on` (or a new zone: a
//! restart, a hot upgrade).
//! It does not see a crash after the callback returned (signing, sending).
//!
//! `cfm_certs_own_v1` says whether the store can serve the node, for CFM's
//! health probe, which then takes the edge out of the path.

use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize};
use ngx::ffi::{ngx_http_core_srv_conf_t, ngx_http_ssl_module, ngx_http_ssl_srv_conf_t};
use ngx::http::NgxHttpCoreModule;
use ngx::http::HttpModuleMainConf;

/// A pair the callback refused is tried again after this long: one that did not
/// parse (it did at load), one OpenSSL would not set.
const REPARSE_SECS: u64 = 60;
const RESET_SECS: u64 = 600;

/// Parsed pairs kept per worker; over it a pair is parsed for each handshake.
const CACHE_MAX: usize = 4096;
/// Two workers dead in the callback within this long turn it off.
const CRASH_WINDOW_SECS: u64 = 600;
/// A file not taken for this many intervals: the store is behind (5 minutes
/// at the default interval).
const BEHIND_INTERVALS: u64 = 30;
/// What `cfm_certs_own_v1` answers: `own=` is off; the store can serve the
/// node; and why it cannot.
const OWN_OFF: c_int = 0;
const OWN_SERVES: c_int = 1;
const OWN_BREAKER: c_int = 2;
const OWN_EMPTY: c_int = 3;
const OWN_BAD: c_int = 4;
/// Pairs set aside at once, at most; one more opens the breaker.
pub(super) const ASIDE_MAX: usize = 8;
/// A store empty or damaged this long cannot serve the node. A
/// damaged one is loaded again within a tick (10 s), and CFM's probe wants
/// three answers in a row (6 s) before it acts, so that load comes first.
const OWN_BROKEN_SECS: u64 = 5;
/// The summary line, per worker.
const SUMMARY_SECS: u64 = 600;
/// Timings kept per summary.
const TIMINGS: usize = 256;

/// What became of a handshake; the counters' order in the summary line.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum Did {
    /// the native pair was set
    Set = 0,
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
    /// the breaker is open
    Off,
    /// two workers died on this pair
    Aside,
}
const N_DID: usize = 10;
const DID_NAMES: [&str; N_DID] = ["set", "miss", "nosni", "busy", "empty", "bad", "pair", "set_fail", "off", "aside"];

unsafe extern "C" {
    fn SSL_get_servername(ssl: *const c_void, kind: c_int) -> *const c_char;
    fn SSL_CTX_set_cert_cb(ctx: *mut c_void, cb: Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>, arg: *mut c_void);
    fn SSL_certs_clear(ssl: *mut c_void);
    fn SSL_use_cert_and_key(ssl: *mut c_void, x: *mut c_void, k: *mut c_void, chain: *mut c_void, over: c_int) -> c_int;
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

/// Parses a pair (the certificate with its whole chain, the key; an encrypted
/// one does not parse) and checks that the key is the certificate's.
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
    /// refusal may have been a moment's (memory), and no other store has the
    /// name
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
    did: [u64; N_DID],
    cache: Cache,
    us: Vec<u32>,
    us_seen: u64,
    said_at: u64,
    said: u64,
    /// since when the store has not taken its file (monotonic seconds), and
    /// whether that has been said
    behind_since: Option<u64>,
    behind: bool,
    /// the last answer of `serves`
    answered: c_int,
}

impl Callback {
    pub(super) fn new() -> Self {
        Callback {
            did: [0; N_DID],
            cache: Cache::default(),
            us: Vec::with_capacity(TIMINGS),
            us_seen: 0,
            said_at: mono_secs(),
            said: 0,
            behind_since: None,
            behind: false,
            answered: OWN_SERVES,
        }
    }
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

/// OpenSSL's certificate callback with `own=on`. 1, always: the handshake goes
/// on, with the store's pair or the server's own certificate.
unsafe extern "C" fn own_callback(ssl: *mut c_void, _arg: *mut c_void) -> c_int {
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() || ssl.is_null() {
        return 1;
    }
    // SAFETY: the Worker lives for the worker's whole life; the timer's
    // `&mut` is never held while a handshake runs (one thread)
    let w = unsafe { &*w };
    let t = Instant::now();
    let Ok(mut cb) = w.cb.try_borrow_mut() else {
        return 1;
    };
    // SAFETY: the handshake's SSL
    let did = unsafe { answer(w, &mut cb, ssl) };
    cb.did[did as usize] += 1;
    if did == Did::Set {
        // the last TIMINGS of the window
        let us = u32::try_from(t.elapsed().as_micros()).unwrap_or(u32::MAX);
        let at = (cb.us_seen % TIMINGS as u64) as usize;
        cb.us_seen += 1;
        if at < cb.us.len() {
            cb.us[at] = us;
        } else {
            cb.us.push(us);
        }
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
    // from here to the end of the callback a crash is this pair's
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
                    say(NGX_LOG_WARN, &format!("a pair does not parse, or its key is not its certificate's: the server's own certificate answers (sni={})", safe(sni)));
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
    // SAFETY: the handshake's SSL and a parsed pair
    let did = unsafe { put(ssl, p) };
    if did == Did::SetFail {
        // it rarely changes its mind: not asked again for a while (a refusal
        // holds nothing, so the cap does not count)
        cache.refuse(id, RESET_SECS);
        say(NGX_LOG_ERR, &format!("OpenSSL refuses a pair: the server's own certificate answers (sni={})", safe(sni)));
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
        // whole for the handshake that then gets them.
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

/// Counts the workers that died in the callback. The second within
/// CRASH_WINDOW_SECS sets their pair aside if both died on the same one, and
/// opens the breaker otherwise. By every worker, at its start and at
/// every tick; each mark is counted once.
pub(super) fn fallen(h: &Header, log: *mut ngx_log_t) {
    h.readers.fallen(owner_dead, |mark| {
        // one that went in before the pair was set aside: nothing new
        if mark != rd::MARK_IN && is_aside(h, mark) {
            ngx_log_error!(NGX_LOG_ERR, log, "ngx_cfm: cfm_certs_callback: another worker died on a pair already set aside");
            return;
        }
        // 0 is "none yet": a clock that starts there counts from 1. One swap
        // for both halves (Header::cb_crash)
        let now = mono_secs().clamp(1, u64::from(u32::MAX));
        let was = h.cb_crash.swap(u64::from(short(mark)) << 32 | now, Ordering::AcqRel);
        let (before, last) = ((was >> 32) as u32, was & u64::from(u32::MAX));
        if last != 0 && now.saturating_sub(last) <= CRASH_WINDOW_SECS {
            if mark != rd::MARK_IN && before == short(mark) && set_aside(h, mark) {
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
                    "ngx_cfm: cfm_certs_callback: OFF: two workers died in the native certificate callback within {}s; own=on: every name gets its server's own certificate until own= is turned off and on again, or a restart",
                    CRASH_WINDOW_SECS
                );
            }
        } else {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_callback: a worker died in the native certificate callback; another within {}s turns it off, or sets their pair aside if it is the same",
                CRASH_WINDOW_SECS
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

/// The timer's part. `taken`: the store holds the file as it is now.
pub(super) fn tick(w: &Worker, h: &Header, taken: bool, now: u64, log: *mut ngx_log_t) {
    let mut cb = w.cb.borrow_mut();
    let cb = &mut *cb;
    let after = (w.interval as u64 / 1000).max(1) * BEHIND_INTERVALS;
    let behind = lasted(!taken, &mut cb.behind_since, now, after);
    if behind != cb.behind {
        cb.behind = behind;
        if behind {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_callback: the store has not taken {}: {}",
                w.shown,
                if rd::half(h.state.load(Ordering::Acquire)) > 1 {
                    "it holds nothing"
                } else {
                    "it goes on serving what it holds"
                }
            );
        } else {
            ngx_log_error!(NGX_LOG_WARN, log, "ngx_cfm: cfm_certs_callback: the store is up to date again");
        }
    }
    serves(w, h, cb, now, log);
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
/// inside the callback (it pins this process's one slot).
pub(super) fn names(w: &Worker, h: &Header) -> Option<Result<(usize, usize), c_int>> {
    let slot = w.slot?;
    // SAFETY: pinned until `unpin`
    let r = h.readers.pin(slot, &h.state).map(|state| unsafe { open_pinned(w, h, state) }.map(|v| (v.n_exact(), v.n_wild())));
    h.readers.unpin(slot);
    r
}

/// Whether the store can serve the node (OWN_SERVES) or not, and why
/// (OWN_BREAKER, OWN_EMPTY, OWN_BAD). A worker without a reader slot is no reason: it
/// is one worker, and tries again for one. The clock is the zone's, so it
/// does not start again with each worker asked.
fn serves(w: &Worker, h: &Header, cb: &mut Callback, now: u64, log: *mut ngx_log_t) -> c_int {
    // a check that failed is the node's, not only of the worker that made
    // it: the load after it clears `reseed`
    let (known, broken) = if h.reseed.load(Ordering::Acquire) == RESEED_CHECK {
        (true, Some(OWN_BAD))
    } else {
        match names(w, h) {
            Some(Err(LOOKUP_EMPTY) | Ok((0, 0))) => (true, Some(OWN_EMPTY)),
            Some(Err(_)) => (true, Some(OWN_BAD)),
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
        (OWN_BREAKER, "the breaker is open")
    } else {
        match broken {
            Some(OWN_EMPTY) if long => (OWN_EMPTY, "the store is empty"),
            Some(_) if long => (OWN_BAD, "the store is damaged"),
            _ => (OWN_SERVES, ""),
        }
    };
    if is != cb.answered {
        cb.answered = is;
        if is == OWN_SERVES {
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

/// Says that this binary reads `own=` (phase 4c, NATIVE-CERTS.md): CFM looks
/// for this exported name in the binary; and, to its health endpoint, whether
/// the store can serve the node: 0 `own=` is off (or outside a worker), 1 it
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
    // SAFETY: as in `own_callback`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: the Worker and the zone's header live for the worker's life
    unsafe {
        if w.is_null() {
            return if NOT_STARTED.load(Ordering::Relaxed) { OWN_BAD } else { OWN_OFF };
        }
        if !(*w).own {
            return OWN_OFF;
        }
        let w = &*w;
        let Ok(mut cb) = w.cb.try_borrow_mut() else {
            return OWN_SERVES;
        };
        serves(w, &*w.header, &mut cb, mono_secs(), (*ngx::ffi::ngx_cycle).log)
    }
}

/// How many pairs are set aside (`own=on`; 0 without it).
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_aside_v1() -> c_int {
    // SAFETY: as in `own_callback`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return 0;
    }
    // SAFETY: the Worker and the zone's header live for the worker's life
    let h = unsafe { &*(*w).header };
    h.cb_aside.iter().filter(|a| a.load(Ordering::Acquire) != 0).count() as c_int
}

/// How many exact names and wildcard zones the store holds, for the counts
/// cfm-admin shows. 1: written, 0: nothing to
/// count (no store in this worker, empty, damaged, busy).
///
/// # Safety
/// `exact` and `wild` are writable. In a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_counts_v1(exact: *mut u64, wild: *mut u64) -> c_int {
    // SAFETY: as in `own_callback`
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

/// Whether the store answers handshakes in this worker, for /__ssl_debug: 0
/// `own=` is off (or outside a worker), 1 it does, 2 the breaker is open.
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_callback_v1() -> c_int {
    // SAFETY: as in `own_callback`
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    // SAFETY: the Worker and the zone's header live for the worker's life
    unsafe {
        if w.is_null() || !(*w).own {
            0
        } else if (*(*w).header).cb_off.load(Ordering::Acquire) != 0 {
            2
        } else {
            1
        }
    }
}
