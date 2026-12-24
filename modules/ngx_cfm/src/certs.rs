//! `cfm_certs_shadow`: the native certificate store, phase 1 (shadow).
//!
//! What it does, and only this: with `cfm_certs_shadow <path>;` in the http
//! block, each worker looks at the cfm daemon's sslcollector snapshot
//! (`/var/lib/cfm/sslcollector/dump.json`, the file the edge Lua seeds its
//! own store from) every `interval`. When the file changed, ONE worker (the
//! claim lock, tried, never waited on) reads it with `cfm_certs` (the
//! Lua's semantics), checks the result against its own index, and writes it
//! as a flat blob into the idle half of a shared-memory zone, then makes that
//! half the current one. Every worker then checks the current blob (its
//! checksum, and every name against the blob's own tables) and says so in
//! the log.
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
//! One lock, the claim (the slab mutex of a small zone of its own,
//! `cfm_certs_shadow_claim`), which the master frees when a worker dies
//! holding it (ngx_unlock_mutexes), so no process ever guesses whether a
//! holder is alive: one worker at a time reads, parses and writes the idle
//! half, and checks the current one. Tried, never waited on: busy means
//! "next tick". All the header's bookkeeping is changed under it.
//!
//! A lookup (`cfm_certs_lookup_v1`, a handshake's) takes no lock
//! (`cfm_certs::readers`, ROADMAP §4, a phase 4 prerequisite): the store's
//! state is one word (generation, flags, current half), a lookup pins the
//! word it read in a slot of its own process and enters the half only if
//! the word is still current, and the loader neither writes nor zeroes a
//! half a slot names. So a lookup never meets another's lock or a
//! publish's; the loader waits for the few lookups still in the old half
//! (microseconds) before it zeroes it, and puts the zeroing off (to the
//! next write into that half) if one stays. The data lock this replaced
//! (2026-12-21) made a lookup that met another worker's answer BUSY.

//! Phase 3c, step 2: when the daemon also writes `dump.blob` and
//! `dump.manifest` next to the file (CFM's sslcollector), each load reads
//! the manifest and, if it is bound to the file it just read (its size and
//! sha256), the blob it names, with the same trust checks, and compares it
//! with this file's own encoding (`blob=` on the `loaded` line). Nothing is
//! loaded from the blob yet.
//!
//! Nothing here runs outside the timer. Without the directive nothing is set
//! up (no zone, no timer), and each process says so at info.
//!
//! The file is trusted only as the daemon writes it: a regular file owned by
//! `owner=` (root by default) and not group- or world-writable, in a
//! directory owned by root or `owner=` that only its owner can write. Any
//! other file there is refused, never followed (a symlink) and never waited
//! on (a FIFO). The directory was group-writable by the edge's own user
//! before CFM #2123 (0750 since, at every daemon start): a node whose daemon
//! has not restarted since loads nothing here until it does.

use core::cell::{Cell, RefCell};
use core::ffi::{c_char, c_int, c_ulong, c_void};
use std::collections::HashMap;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use std::ffi::OsStr;
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::time::Instant;

use cfm_certs::readers::{self as rd, Readers};

pub(crate) mod callback;

use cfm_certs::{parse_manifest, BlobView, ClaimWait, Index, Manifest, MANIFEST_MAX};
use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_ERR, NGX_LOG_INFO, NGX_LOG_WARN, madvise, ngx_add_timer, ngx_command_t, ngx_conf_t,
    ngx_current_msec, ngx_cycle_t, ngx_event_t, ngx_exiting, ngx_int_t, ngx_log_t, ngx_msec_t,
    ngx_pagesize, ngx_parse_size, ngx_parse_time, ngx_quit, ngx_shared_memory_add, ngx_shm_zone_t,
    ngx_shmtx_trylock, ngx_shmtx_unlock, ngx_slab_alloc, ngx_slab_pool_t, ngx_str_t, ngx_terminate,
    ngx_worker, openat, O_CLOEXEC, O_DIRECTORY, O_PATH,
};
use ngx::ngx_log_error;

/// Default and bounds of `max=` (the size of ONE half of the zone).
const MAX_DEFAULT: usize = 96 << 20;
const MAX_MIN: usize = 1 << 20;
const MAX_MAX: usize = 1 << 30;
/// Default and bounds of `interval=`, in ms.
const INTERVAL_DEFAULT: ngx_msec_t = 10_000;
const INTERVAL_MIN: ngx_msec_t = 1_000;
/// A lock one live process has held this long is reported (it is never
/// taken from a live process; the master frees it if the holder dies).
const LOCK_STALE_SECS: u64 = 300;
/// How long the loader waits for the lookups still in a half before it
/// gives up writing (or zeroing) it: a lookup takes microseconds; only one
/// that is wedged, or a process that died mid-lookup, stays (the latter's
/// slot is then cleared).
const READER_WAIT_MS: u128 = 100;
/// A worker re-checks the current blob this often even when it did not
/// change, so a corruption of the zone is seen.
const RECHECK_SECS: u64 = 600;
/// `alone=on`: how long a worker that starts with an empty store waits for
/// another worker's load before it takes connections, and how often it looks.
const COLD_WAIT_MS: u128 = 3000;
const COLD_LOOK: std::time::Duration = std::time::Duration::from_millis(10);
/// A missing or unreadable file is logged again at most this often.
const STAT_LOG_SECS: u64 = 3600;
/// The shrink guard (the Lua's `merge_shrink`, `sslcollector.lua`): a
/// complete dump with fewer than two thirds of the names of the last one
/// taken is merged into what is loaded, not replacing it, for
/// `shrink_hold=` after the shrink was first seen (default and bounds, in
/// seconds), and taken once it lasts that long. Under SHRINK_GUARD_MIN
/// names there is no guard.
const SHRINK_GUARD_MIN: u64 = 3;
const SHRINK_HOLD_DEFAULT: u64 = 3600;
const SHRINK_HOLD_MIN: u64 = 1;
const SHRINK_HOLD_MAX: u64 = 86_400;
/// The largest file the reader takes (~4 times earth's 60 MB on
/// 2026-12-16; a load holds about 2 copies of it at its peak).
const INPUT_MAX: u64 = 256 << 20;

// open(2) flags and errnos std has no name for (the same on x86_64 and
// aarch64 but O_NOFOLLOW; another architecture does not build). A FIFO or a
// symlink in the snapshot's directory must neither block the worker nor be
// followed: the daemon opens it the same way (cfm internal/sslcollector
// snapshot.go, openSnapshotFile).
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
const O_NONBLOCK: i32 = 0o4000;
const ELOOP: i32 = 40;
const ENXIO: i32 = 6;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const MADV_DONTDUMP: i32 = 16;

/// `cfm_certs_shadow`'s configuration, in the http block's main conf.
#[repr(C)]
pub struct MainConf {
    pub path: ngx_str_t,
    pub max: usize,
    pub interval: ngx_msec_t,
    pub owner: u32,
    pub zone: *mut ngx_shm_zone_t,
    /// the claim's zone: its slab mutex is the claim (see the module doc)
    pub claim_zone: *mut ngx_shm_zone_t,
    /// the zone epoch this configuration's workers raise the header to when
    /// they start (zone_init sets it; see Header::epoch)
    pub epoch: u64,
    /// the kept zone's header when a reload kept it (zone_init), so that
    /// `init_module` applies the reload's decision once nginx has committed
    /// the new cycle; null for a new zone
    pub reused: *const c_void,
    /// `serve=on`: 3b, the native store may serve (ROADMAP §4); the Lua asks
    /// `cfm_certs_serve_v1`. Off when absent.
    pub serve: bool,
    /// `blob=on`: 3c step 3, a load takes the daemon's blob bound to the
    /// file in place of the parse (`cfm_certs_blob_v1` says the binary
    /// reads it). Off when absent.
    pub blob: bool,
    /// `shrink_hold=`: how long a shrunk complete dump is merged before it
    /// is taken (seconds; SHRINK_HOLD_DEFAULT when absent)
    pub shrink_hold: u64,
    /// `parse=on`: every pair is parsed with OpenSSL at load, as the Lua's
    /// `store_pair` does, and a pair that does not parse is refused (its
    /// name kept by keep_old); `cfm_certs_parse_v1` says the binary reads
    /// it. Off when absent.
    pub parse: bool,
    /// `callback=on`: phase 4a (NATIVE-CERTS.md), the native store answers
    /// a handshake before the Lua (`certs/callback.rs`). It implies
    /// `parse=on`, and a pair whose key is not its certificate's is refused
    /// at load too. Off when absent.
    pub callback: bool,
    /// `alone=on`: phase 4b (NATIVE-CERTS.md), the Lua's store sleeps until
    /// `cfm_certs_alone_v1` says it is needed: nothing is passed to it that
    /// this store can serve, and an empty store is loaded before a worker
    /// takes connections. Nothing without `callback=on`. Off when absent.
    pub alone: bool,
    /// `own=on`: phase 4c (NATIVE-CERTS.md), the certificate callback is this
    /// module's own on every TLS server (`callback::take_over`) and the Lua's is
    /// never asked. It implies `callback=on alone=on`. Off when absent.
    pub own: bool,
    /// `cfm_waf_rules`: the loaded rules file (waf.rs owns it; null without
    /// the directive). Here because it is the module's one main conf.
    pub waf: *mut cfm_waf::RuleSet,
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
            owner: 0,
            zone: ptr::null_mut(),
            claim_zone: ptr::null_mut(),
            epoch: 0,
            reused: ptr::null(),
            serve: false,
            blob: false,
            shrink_hold: SHRINK_HOLD_DEFAULT,
            parse: false,
            callback: false,
            alone: false,
            own: false,
            waf: ptr::null_mut(),
        }
    }
}

const _: () = assert!(core::mem::align_of::<MainConf>() <= 8);

const NONE: u32 = u32::MAX;
const MAGIC: u64 = 0x4346_4d43_4552_5441; // "CFMCERTA": the header's layout

/// The zone's header. Allocated once from the zone's slab pool, in the
/// master, when the zone is new; a reload with the same zone keeps it (and
/// the blob in it). `buf` and `max` are written there and never change; a
/// worker does not follow them: it takes the halves from its own mapping
/// (`Worker::buf`) and checks they agree. Everything else is an atomic,
/// changed only by the holder of the claim, and by the master's reload
/// decision (`on_reload`), which takes no lock: an old configuration's
/// worker may be mid-load then, and checks `stale` before each write so as
/// not to undo it; a write that lands after the master decided anyway is
/// repaired by `settle` before the claim is let go. A lookup reads only
/// `state`, `len` and its own slot in `readers` (cfm_certs::readers).
#[repr(C)]
struct Header {
    magic: u64,
    max: usize,
    buf: [usize; 2],
    /// The store's state, one word (`cfm_certs::readers::pack`): the
    /// generation (one per publish), the current blob's flags
    /// (LOOKUP_FLAG_*) and the current half. Written by the loader alone,
    /// in one store when it makes a half current, so a reader takes the
    /// three of one publish in one load (`cur_*`).
    state: AtomicU64,
    /// each half's length; while a half is written, the larger of its old
    /// and new lengths, so a write that dies half way is zeroed by the next
    len: [AtomicU64; 2],
    sum: [AtomicU64; 2],
    /// dev, ino, size, mtime, ctime (s, ns) of the last file a load was
    /// tried on (taken or refused for what it is): not read again until it
    /// changes. ctime too: a chmod or chown (the operator fixing a refused
    /// file) changes nothing else.
    tried_id: [AtomicU64; ID_LEN],
    /// length and FNV-1a of the last file loaded: the same content renamed
    /// in again (a touch) is not parsed again
    input_len: AtomicU64,
    input_sum: AtomicU64,
    /// the same of the last content a parse was started on: content that
    /// was refused, or killed the worker parsing it, is not parsed again
    /// when the daemon only re-stamps its time
    tried_len: AtomicU64,
    tried_sum: AtomicU64,
    /// not RESEED_NONE: the next load replaces, even an incomplete dump,
    /// and says why (after a reload over a merged blob, as the Lua's new
    /// workers seed from the file; after a failed check, whose blob must not
    /// be merged)
    reseed: AtomicU32,
    /// (The current blob's flags are in `state`: LOOKUP_FLAG_* bits, also
    /// the lookup's `flags`: MERGED, an incomplete dump merged into what was loaded;
    /// INCOMPLETE, it came from a dump that said `complete: false` (merged
    /// or replaced); PARTIAL, a pair of its dump was refused by the shape
    /// check (a parse refusal, `parse=on`, sets no flag: the Lua refuses the
    /// same pair, per name). A reload re-reads a MERGED or INCOMPLETE blob,
    /// or one holding a kept pair (`kept_any`): only a complete file's
    /// content is the file's alone, which the same file gives again.)
    /// 1: `tried_id` names the file the current blob was loaded from (or
    /// the same content renamed in); 0: a file refused, or not yet tried. A
    /// reload judges a refused file again (`owner=` or `path=` may have
    /// changed), never a loaded one.
    tried_loaded: AtomicU32,
    /// the newest configuration nginx committed. A reload that keeps the
    /// zone gives its configuration the next epoch (zone_init, in the
    /// master); the master raises this to it once the cycle is committed
    /// (`on_commit`, init_module: a failure after that is fatal), and that
    /// configuration's workers raise it again when they start. A reload that
    /// fails before the commit (a listen, another zone) changes nothing, so
    /// the old workers stay current. A worker of an older epoch (an old worker still ticking until
    /// its QUIT arrives) no longer writes anything here: it would undo what
    /// the master decided for the new configuration.
    epoch: AtomicU64,
    /// The shrink guard's state (SHRINK_GUARD_MIN): the names (exact +
    /// wild) of the last complete dump that replaced the store, 0 before
    /// the first; and when the shrink now held was first seen (monotonic
    /// seconds, at least 1; 0: none). Kept with the zone, so a reload does
    /// not end a hold.
    taken_n: AtomicU64,
    shrink_since: AtomicU64,
    /// 1: the current half was published by the shrink guard
    /// (`merge_shrink`), so the hold's end reads its file again
    shrink_merged: AtomicU32,
    /// 1: the current half holds a pair keep_old kept, so it is not the
    /// file's alone: a reload re-reads the file (as for MERGED)
    kept_any: AtomicU32,
    /// 1: the current half was loaded with `parse=on`. A reload that changes
    /// `parse=` re-reads the file (`on_reload`), and the content hashes
    /// carry the mode (`PARSE_SALT`), so the same content loads again under
    /// the other mode
    parse_mode: AtomicU32,
    /// One slot per worker process: the state word it is reading the store
    /// under, if any (`cfm_certs::readers`). The loader never writes or
    /// zeroes a half a slot names: a lookup takes no lock.
    readers: Readers,
    /// The certificate callback's breaker (`certs/callback.rs`): not 0 = open,
    /// the Lua serves everything; and when a worker last died in the callback
    /// (monotonic seconds in the low half, 0: never) with the short name of
    /// what it was working on in the high half (`callback::short`): one word,
    /// or two workers counting two deaths at once would mix them up. A reload
    /// to a configuration without `callback=on` clears both, no other does.
    cb_off: AtomicU32,
    cb_crash: AtomicU64,
    /// With `own=on` the pairs set aside because two workers died on them (0:
    /// free). One goes when the store no longer holds it (`callback::let_go`);
    /// a reload to a configuration without `own=on` clears them all
    cb_aside: [AtomicU64; callback::ASIDE_MAX],
    /// `own=on`: since when the store has not been able to serve the node
    /// (monotonic seconds, 0: it can). Every worker's: any of them may be
    /// asked (`cfm_certs_own_v1`)
    cb_broken_at: AtomicU64,
}

/// The current half (0 or 1), or NONE.
fn cur_active(h: &Header) -> u32 {
    let a = rd::half(h.state.load(Ordering::SeqCst));
    if a > 1 { NONE } else { a }
}

/// The current generation (0: nothing published yet).
fn cur_gen(h: &Header) -> u64 {
    rd::generation(h.state.load(Ordering::SeqCst))
}

/// The current blob's LOOKUP_FLAG_* bits.
fn cur_flags(h: &Header) -> u32 {
    rd::flags(h.state.load(Ordering::SeqCst))
}

const ID_LEN: usize = 7;

/// Mixed into the content hashes of a load made with `parse=on`.
/// (times the mode, `parse_mode`: 0 without it)
const PARSE_SALT: u64 = 0x7061_7273_653d_6f6e; // "parse=on"

/// What a load checks of each pair: 0 its shape, 1 that OpenSSL parses it
/// (`parse=on`), 2 also that the key is the certificate's (`callback=on`).
fn parse_mode(parse: bool, callback: bool) -> u32 {
    match (parse, callback) {
        (_, true) => 2,
        (true, false) => 1,
        (false, false) => 0,
    }
}

const RESEED_NONE: u32 = 0;
const RESEED_RELOAD: u32 = 1;
const RESEED_CHECK: u32 = 2;

/// Forgets the file and its content and asks the next load to replace,
/// saying `why`: the next tick reads the file again whatever it was.
fn forget(h: &Header, why: u32) {
    write_id(&h.tried_id, [0; ID_LEN]);
    h.input_len.store(0, Ordering::Release);
    h.input_sum.store(0, Ordering::Release);
    h.tried_len.store(0, Ordering::Release);
    h.tried_sum.store(0, Ordering::Release);
    h.tried_loaded.store(0, Ordering::Release);
    h.reseed.store(why, Ordering::Release);
}

/// What a reload does to a kept zone, in the master. The Lua's new workers
/// seed from the file as it is now, so the native store must too, unless
/// what it holds is already exactly that file:
/// - the blob came from a complete file (neither MERGED nor INCOMPLETE),
///   that file was published
///   (`tried_loaded`), and the path still names it (lstat, `path` of the
///   new configuration): kept, the file not read again. On earth
///   (2026-12-17) every reload had re-parsed 60 MB (~0.55 s in one worker,
///   18 reloads a day) for the content it already held;
/// - anything else (a merged blob, a refused or never-tried file, a file
///   that changed since the last tick, a path that is gone or another file):
///   the next load replaces (`reason=reload`), even with an incomplete
///   dump. The content hash is kept, so the same content renamed in is
///   still not parsed again.
fn on_reload(h: &Header, path: &[u8], parse: u32) {
    let now = std::fs::symlink_metadata(OsStr::from_bytes(path))
        .ok()
        .map(|m| file_id(&m));
    let kept = cur_flags(h) & (LOOKUP_FLAG_MERGED | LOOKUP_FLAG_INCOMPLETE) == 0
        && h.kept_any.load(Ordering::Acquire) == 0
        && h.parse_mode.load(Ordering::Acquire) == parse
        && h.tried_loaded.load(Ordering::Acquire) != 0
        && now == Some(read_id(&h.tried_id));
    if !kept {
        reload_reseed(h);
    }
}

/// A reload's "not kept": the file is judged again and the next load
/// replaces (`reason=reload`). Also applied by a worker that finds, after
/// its own writes, that a reload was committed meanwhile (`settle`).
fn reload_reseed(h: &Header) {
    write_id(&h.tried_id, [0; ID_LEN]);
    h.tried_len.store(0, Ordering::Release);
    h.tried_sum.store(0, Ordering::Release);
    h.tried_loaded.store(0, Ordering::Release);
    if cur_flags(h) & LOOKUP_FLAG_MERGED != 0 || h.kept_any.load(Ordering::Acquire) != 0 {
        // the merged content is not the file's: a same-content skip
        // must not keep it
        h.input_len.store(0, Ordering::Release);
        h.input_sum.store(0, Ordering::Release);
    }
    // a failed check's reseed stands: its load must not merge from the half
    // that failed (the shrink guard and an incomplete file during a hold
    // merge on a reload's)
    if h.reseed.load(Ordering::Acquire) != RESEED_CHECK {
        h.reseed.store(RESEED_RELOAD, Ordering::Release);
    }
}

/// The fence after a worker's writes to the header (ROADMAP §4, the publish
/// window). A worker checks `stale` before it writes, but the master can
/// commit a reload between that check and the writes, and decide
/// (`on_reload`) from a header the worker then overwrites: a `reseed` put
/// back to none, a file marked tried or loaded that the new configuration
/// must judge again. The two sides are ordered as in Dekker's: the worker
/// writes, fences and reads the epoch; the master raises the epoch, fences
/// and reads what it decides from. At least one sees the other: either the
/// master decided from the worker's writes, or the worker sees it is stale
/// now and applies the reload's "not kept" itself, the conservative answer
/// (one more parse at most). Under the claim, so no new worker loads in
/// between.
fn settle(w: &Worker, h: &Header, log: *mut ngx_log_t) {
    fence(Ordering::SeqCst);
    if stale(w, h) {
        reload_reseed(h);
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: a reload was committed during this load: the file is judged again"
        );
    }
}

const _: () = assert!(core::mem::align_of::<Header>() <= 8);

/// The system's monotonic clock in seconds (nginx's cached CLOCK_MONOTONIC).
fn mono_secs() -> u64 {
    // SAFETY: nginx's cached time, updated by this process's event loop
    (unsafe { ngx_current_msec } as u64) / 1000
}

/// FNV-1a, 64 bit: a cheap check that the blob a worker reads is the one the
/// loader wrote, and that a file's content did not change. Not a security
/// boundary: only cfm-edge's own processes write the zone, and only a file
/// of `owner=` is read.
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

/// Keeps both halves (every site's private key) out of this process's core
/// dumps. Best effort: a failure changes nothing else.
unsafe fn no_dump(buf: [usize; 2], max: usize) {
    for b in buf {
        // SAFETY: a page-aligned range of the zone (slab pages)
        unsafe { madvise(b as *mut c_void, max, MADV_DONTDUMP) };
    }
}

/// `cfm_certs_shadow <path> [max=<size>] [interval=<time>] [owner=<uid>] [serve=on|off] [blob=on|off] [shrink_hold=<time>] [parse=on|off] [callback=on|off] [alone=on|off] [own=on|off];`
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
        let mut owner: u32 = 0;
        let mut serve = false;
        let mut blob = false;
        let mut shrink_hold = SHRINK_HOLD_DEFAULT;
        let mut parse = false;
        let mut callback = false;
        let mut alone = false;
        let mut own = false;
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
            } else if let Some(rest) = s.strip_prefix(b"owner=") {
                match core::str::from_utf8(rest)
                    .ok()
                    .and_then(|x| x.parse::<u32>().ok())
                {
                    Some(u) => owner = u,
                    None => {
                        return c"has an invalid owner= (a numeric uid)".as_ptr() as *mut c_char;
                    }
                }
            } else if let Some(rest) = s.strip_prefix(b"shrink_hold=") {
                let mut x = ngx_str_t {
                    len: rest.len(),
                    data: rest.as_ptr() as *mut u8,
                };
                // seconds
                let secs = ngx_parse_time(&mut x, 1);
                if secs < 0
                    || (secs as u64) < SHRINK_HOLD_MIN
                    || (secs as u64) > SHRINK_HOLD_MAX
                {
                    return c"has an invalid shrink_hold= (1s to 1d)".as_ptr() as *mut c_char;
                }
                shrink_hold = secs as u64;
            } else if s == b"serve=on" {
                serve = true;
            } else if s == b"serve=off" {
                serve = false;
            } else if s == b"blob=on" {
                blob = true;
            } else if s == b"blob=off" {
                blob = false;
            } else if s == b"parse=on" {
                parse = true;
            } else if s == b"parse=off" {
                parse = false;
            } else if s == b"callback=on" {
                callback = true;
            } else if s == b"callback=off" {
                callback = false;
            } else if s == b"alone=on" {
                alone = true;
            } else if s == b"alone=off" {
                alone = false;
            } else if s == b"own=on" {
                own = true;
            } else if s == b"own=off" {
                own = false;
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
        // the claim's own zone: nothing but its slab mutex is used
        let mut claim_name = ngx_str_t {
            len: b"cfm_certs_shadow_claim".len(),
            data: b"cfm_certs_shadow_claim".as_ptr() as *mut u8,
        };
        let claim = ngx_shared_memory_add(
            cf,
            &mut claim_name,
            8 * ngx_pagesize,
            ptr::addr_of_mut!(crate::ngx_http_cfm_module) as *mut c_void,
        );
        if claim.is_null() {
            return c"could not add its shared memory zone".as_ptr() as *mut c_char;
        }
        if !(*claim).data.is_null() {
            return c"zone \"cfm_certs_shadow_claim\" is already in use".as_ptr() as *mut c_char;
        }
        (*claim).init = Some(claim_zone_init);
        (*claim).data = conf;
        (*zone).init = Some(zone_init);
        (*zone).data = conf;
        mcf.claim_zone = claim;
        mcf.path = path;
        mcf.max = max;
        mcf.interval = interval;
        mcf.owner = owner;
        mcf.serve = serve;
        mcf.blob = blob;
        mcf.shrink_hold = shrink_hold;
        mcf.parse = parse;
        // whatever callback= and alone= say: nothing is behind it
        mcf.callback = callback || own;
        mcf.alone = alone || own;
        mcf.own = own;
        mcf.zone = zone;
        ptr::null_mut()
    }
}

/// The module's init_module hook, in the master after nginx committed a new
/// cycle (a failure there is fatal, never a rollback): a reload that kept
/// the zone applies its decision now.
pub unsafe fn on_commit(mcf: &MainConf) {
    if mcf.reused.is_null() {
        return;
    }
    // SAFETY: the kept zone's header, mapped by the committed cycle
    let h = unsafe { &*(mcf.reused as *const Header) };
    // the new configuration is committed (a failure from here on is
    // fatal): the old workers are stale from now, not only once a new worker
    // has started, so none of them publishes over the decision below after
    // its next `stale` check
    h.epoch.fetch_max(mcf.epoch, Ordering::AcqRel);
    // paired with `settle` in the workers: the epoch is raised before the
    // header is read
    fence(Ordering::SeqCst);
    on_reload(h, str_of(&mcf.path), parse_mode(mcf.parse, mcf.callback));
    // the callback's breaker stays open over a reload (a busy node reloads
    // many times a day, and each would cost it two more workers): a
    // configuration without callback= closes it
    if !mcf.callback {
        h.cb_off.store(0, Ordering::Release);
        h.cb_crash.store(0, Ordering::Release);
    }
    if !mcf.own {
        for a in &h.cb_aside {
            a.store(0, Ordering::Release);
        }
        h.cb_broken_at.store(0, Ordering::Release);
    }
}

/// The last epoch zone_init gave a configuration (in the master, which keeps
/// it across reloads).
static LAST_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The claim zone's init, in the master: nginx made its slab pool and mutex,
/// which is all it is for. `data` (kept on a reload) is only a marker.
unsafe extern "C" fn claim_zone_init(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped
    unsafe {
        (*zone).data = if data.is_null() {
            (*zone).shm.addr.cast()
        } else {
            data
        };
    }
    Status::NGX_OK.into()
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
            // the reload's decision (on_reload) and the epoch's raise wait for
            // init_module: a cycle init can still fail after this (listen,
            // another zone) and keep the old workers, which must then go on
            // as they were
            (*(*zone).data.cast::<MainConf>()).reused = data;
            // the epoch this configuration's workers take: past every epoch
            // given before (two reloads can follow before the first one's
            // workers have raised the header)
            let next = h
                .epoch
                .load(Ordering::Acquire)
                .max(LAST_EPOCH.load(Ordering::Relaxed))
                + 1;
            LAST_EPOCH.store(next, Ordering::Relaxed);
            (*(*zone).data.cast::<MainConf>()).epoch = next;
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
                state: AtomicU64::new(rd::EMPTY),
                len: [AtomicU64::new(0), AtomicU64::new(0)],
                sum: [AtomicU64::new(0), AtomicU64::new(0)],
                tried_id: Default::default(),
                input_len: AtomicU64::new(0),
                input_sum: AtomicU64::new(0),
                tried_len: AtomicU64::new(0),
                tried_sum: AtomicU64::new(0),
                reseed: AtomicU32::new(RESEED_NONE),
                tried_loaded: AtomicU32::new(0),
                epoch: AtomicU64::new(0),
                taken_n: AtomicU64::new(0),
                shrink_since: AtomicU64::new(0),
                shrink_merged: AtomicU32::new(0),
                kept_any: AtomicU32::new(0),
                parse_mode: AtomicU32::new(0),
                readers: Readers::default(),
                cb_off: AtomicU32::new(0),
                cb_crash: AtomicU64::new(0),
                cb_aside: Default::default(),
                cb_broken_at: AtomicU64::new(0),
            },
        );
        no_dump([b0, b1], mcf.max);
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
    owner: u32,
    header: *const Header,
    /// this process's reader slot (`Header::readers`) and its name in it;
    /// None: every slot was a live process's, and lookups answer BUSY
    slot: Option<usize>,
    slot_owner: u64,
    /// when to try again for a slot, and for a zeroing put off (monotonic s)
    slot_retry_at: u64,
    zero_retry_at: u64,
    /// the claim zone's slab pool: its mutex is the claim
    claim_sp: *mut ngx_slab_pool_t,
    /// the two halves and their size, from this process's own mapping
    buf: [usize; 2],
    max: usize,
    checked_gen: u64,
    checked_at: u64,
    stat_err: Option<(String, u64)>,
    /// the last read error (an I/O error is retried every tick, said hourly)
    read_err: Option<(String, u64)>,
    /// the hold this worker's tries of the claim are refused by
    busy: ClaimWait,
    /// the zone's epoch when this worker started (see Header::epoch)
    epoch: u64,
    /// publishes given up in a row on a reader in the idle half, when to try a load
    /// again, and when it was last said
    publish_fails: u32,
    publish_retry_at: u64,
    publish_said_at: u64,
    /// the generation this process last found good (its `verify` passed, or
    /// its lookup's full open did) and the one it last found bad (0: none):
    /// a lookup opens a good generation without the full check
    /// (`BlobView::open_trusted`) and answers BAD_BLOB for a bad one. Cells:
    /// the lookup holds only `&Worker`. `checked_gen` is set BEFORE a check
    /// and must never stand for "good".
    good_gen: Cell<u64>,
    bad_gen: Cell<u64>,
    /// `serve=on` in this worker's configuration (`cfm_certs_serve_v1`)
    serve: bool,
    /// `blob=on` in this worker's configuration: loads take the daemon's
    /// bound blob in place of the parse (phase 3c step 3)
    blob_on: bool,
    /// `shrink_hold=` in this worker's configuration, seconds
    shrink_hold: u64,
    /// `parse=on` in this worker's configuration, and the pairs this
    /// process has parsed (`ParseCache`): a RefCell, `from_blob` holds only
    /// `&Worker`
    parse_on: bool,
    /// `parse_mode` of this configuration
    parse_mode: u32,
    /// `callback=on` in this worker's configuration, and its state
    callback: bool,
    cb: RefCell<callback::Callback>,
    /// `alone=on` with `callback=on` in this worker's configuration
    alone: bool,
    /// `own=on` in this worker's configuration
    own: bool,
    /// a lookup found the current blob damaged after it was found good: it is
    /// checked again at the next tick, not in up to RECHECK_SECS
    recheck: Cell<bool>,
    parsed: RefCell<ParseCache>,
    /// this tick's load wrote to the header after a `stale` check: `settle`
    /// runs before the claim is let go. `verify`'s `forget` is not covered
    /// and needs not be: it clears more than the reload's decision does, so
    /// the next load replaces either way (its `loaded` line then says
    /// `reason=check`)
    wrote: bool,
}

static mut WORKER: *mut Worker = ptr::null_mut();

/// Called from the module's init_process in a worker.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, mcf: &MainConf) {
    // SAFETY: a new worker with its live cycle; the zone was initialised by
    // the master before the fork
    unsafe {
        let log = (*cycle).log;
        // until this worker has its store: with own=on nothing is behind it
        callback::NOT_STARTED.store(mcf.own, Ordering::Relaxed);
        if mcf.zone.is_null() || (*mcf.zone).data.is_null() {
            return;
        }
        if mcf.claim_zone.is_null() || (*mcf.claim_zone).shm.addr.is_null() {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: the claim's zone is missing: not started"
            );
            return;
        }
        let zone = &*mcf.zone;
        let h = &*(zone.data as *const Header);
        // the halves must lie inside this mapping, apart from each other and
        // from the header, and be the size the configuration says: a header
        // that disagrees is never followed
        let lo = zone.shm.addr as usize;
        let hi = lo + zone.shm.size;
        let max = mcf.max;
        let inside = |b: usize| b >= lo && b.checked_add(max).is_some_and(|e| e <= hi);
        let apart =
            |a: usize, a_len: usize, b: usize, b_len: usize| a + a_len <= b || b + b_len <= a;
        let hp = h as *const Header as usize;
        let hl = core::mem::size_of::<Header>();
        let [b0, b1] = h.buf;
        if h.magic != MAGIC
            || h.max != max
            || !inside(b0)
            || !inside(b1)
            || !apart(b0, max, b1, max)
            || !apart(b0, max, hp, hl)
            || !apart(b1, max, hp, hl)
        {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: the zone's header does not match the configuration: not started"
            );
            return;
        }
        no_dump([b0, b1], max);
        let raw = str_of(&mcf.path);
        let w = Box::new(Worker {
            ev: core::mem::zeroed(),
            path: PathBuf::from(OsStr::from_bytes(raw)),
            shown: safe(raw),
            interval: mcf.interval,
            owner: mcf.owner,
            header: h,
            slot: None,
            slot_owner: 0,
            slot_retry_at: 0,
            zero_retry_at: 0,
            claim_sp: (*mcf.claim_zone).shm.addr as *mut ngx_slab_pool_t,
            buf: [b0, b1],
            max,
            checked_gen: 0,
            checked_at: 0,
            stat_err: None,
            read_err: None,
            busy: ClaimWait::default(),
            epoch: mcf.epoch,
            publish_fails: 0,
            publish_retry_at: 0,
            publish_said_at: 0,
            wrote: false,
            good_gen: Cell::new(0),
            bad_gen: Cell::new(0),
            serve: mcf.serve,
            blob_on: mcf.blob,
            shrink_hold: mcf.shrink_hold,
            parse_on: mcf.parse || mcf.callback,
            parse_mode: parse_mode(mcf.parse, mcf.callback),
            callback: mcf.callback,
            cb: RefCell::new(callback::Callback::new()),
            alone: mcf.alone && mcf.callback,
            own: mcf.own,
            recheck: Cell::new(false),
            parsed: RefCell::new(ParseCache::default()),
        });
        // this configuration's workers have started: older workers stop
        h.epoch.fetch_max(mcf.epoch, Ordering::AcqRel);
        let mut w = w;
        // a reader slot of this process's own: lookups pin the half they
        // read there (cfm_certs::readers). A slot of a process that is gone
        // (a worker that died, an old one that exited without giving it
        // back) is taken over; none left, or no start time: BUSY, said here
        w.slot_owner = own_owner();
        // before the claim, which may take the slot of one that died
        callback::fallen(h, w.own, log);
        w.slot = h.readers.claim(w.slot_owner, owner_dead);
        if w.slot.is_none() {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: no reader slot for this worker ({}): its lookups answer BUSY",
                if w.slot_owner == 0 {
                    "its start time is unreadable"
                } else {
                    "every slot is a live process's"
                }
            );
        }
        let w = Box::into_raw(w);
        WORKER = w;
        (*w).ev.handler = Some(tick);
        (*w).ev.data = w as *mut c_void;
        (*w).ev.log = log;
        if (*w).alone && cur_active(h) == NONE {
            cold_start(&mut *w, h, log);
        }
        // a pending tick never keeps a worker that is shutting down alive
        (*w).ev.set_cancelable(1);
        // spread the workers over the interval
        let first = 1000 + (ngx_worker as ngx_msec_t % 8) * ((*w).interval / 8);
        ngx_add_timer(ptr::addr_of_mut!((*w).ev), first);
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: watching {} every {}ms ({}{}{})",
            (*w).shown,
            (*w).interval,
            if (*w).serve {
                "serve=on: the Lua may serve from it"
            } else {
                "shadow: serves nothing"
            },
            if (*w).blob_on {
                "; blob=on: loads take the daemon's bound blob"
            } else {
                ""
            },
            if (*w).parse_on {
                "; parse=on: every pair is parsed (OpenSSL) at load"
            } else {
                ""
            }
        );
        if (*w).own {
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_certs_callback: own=on: this module's own callback on {} TLS server(s); a name it cannot answer gets the server's own certificate",
                callback::servers()
            );
        } else if (*w).callback {
            callback::install();
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_certs_callback: on: the native store answers a handshake first, the Lua what it passes{}",
                if (*w).alone {
                    "; alone=on: the Lua's store sleeps until it is needed"
                } else {
                    ""
                }
            );
        } else if mcf.alone && ngx_worker == 0 {
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: alone=on does nothing without callback=on"
            );
        }
    }
}

/// `alone=on` and an empty store (a new zone: a restart, a hot upgrade, a
/// changed `max=`): the first load is made here, before this worker takes a
/// connection, since no Lua store covers for it. One worker loads, the others
/// wait for it, COLD_WAIT_MS at most; connections queue in the kernel. A file
/// that is not there, or is refused, holds nobody up: the store stays empty
/// and the Lua's is needed at once (`callback::need`).
fn cold_start(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    let t = Instant::now();
    let mut why = "waited long enough";
    while cur_active(h) == NONE && !stale(w, h) {
        let Ok(m) = std::fs::symlink_metadata(&w.path) else {
            why = "the file cannot be read";
            break;
        };
        // `tried_id` names a file from before its parse: only the claim's
        // holder can tell a load under way from one that failed
        if try_claim(w, log) {
            let id = file_id(&m);
            if cur_active(h) == NONE && id != read_id(&h.tried_id) {
                load(w, h, log, id);
                if core::mem::take(&mut w.wrote) {
                    settle(w, h, log);
                }
            }
            unclaim(w);
            // replaced meanwhile: the new one is tried
            let same = std::fs::symlink_metadata(&w.path).is_ok_and(|m| file_id(&m) == id);
            if cur_active(h) == NONE && same {
                why = "the file was not taken";
                break;
            }
        } else {
            std::thread::sleep(COLD_LOOK);
        }
        if t.elapsed().as_millis() >= COLD_WAIT_MS {
            break;
        }
    }
    // SAFETY: nginx's own clock, in this process's only thread: the timers
    // set after this count from now, not from before the wait
    unsafe { ngx::ffi::ngx_time_update() };
    if stale(w, h) {
        // a reload during the wait: the new configuration's workers load
        return;
    }
    let none = matches!(callback::names(w, h), Some(Ok((0, 0))));
    if none {
        why = "the file has no usable certificate";
    }
    if cur_active(h) == NONE || none {
        w.cb.borrow_mut().cold = true;
        if w.own {
            callback::broken_from_the_start(h);
        }
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: alone=on: nothing loaded at the start after {}ms ({}): {}",
            t.elapsed().as_millis(),
            why,
            if w.own {
                "own=on: every name gets its server's own certificate"
            } else {
                "the Lua's store is needed"
            }
        );
    } else {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: alone=on: the store was ready {}ms after this worker's start",
            t.elapsed().as_millis()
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
        if stale(w, h) {
            // a reload kept the zone and its new workers have started: this
            // worker belongs to the old configuration and is about to be told
            // to quit (info: it happens on every reload that succeeds; a
            // reload that fails starts no worker and stops nobody)
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_certs_shadow: worker of an older configuration: stopped"
            );
            return;
        }
        run(w, h, log);
        w.busy.tick_end();
        ngx_add_timer(ev, w.interval);
    }
}

/// Whether a reload has replaced this worker's configuration since it
/// started: it then writes nothing more to the zone.
fn stale(w: &Worker, h: &Header) -> bool {
    h.epoch.load(Ordering::Acquire) != w.epoch
}

fn file_id(m: &std::fs::Metadata) -> [u64; ID_LEN] {
    [
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime() as u64,
        m.mtime_nsec() as u64,
        m.ctime() as u64,
        m.ctime_nsec() as u64,
    ]
}

fn read_id(a: &[AtomicU64; ID_LEN]) -> [u64; ID_LEN] {
    core::array::from_fn(|i| a[i].load(Ordering::Acquire))
}

fn write_id(a: &[AtomicU64; ID_LEN], v: [u64; ID_LEN]) {
    for (x, y) in a.iter().zip(v) {
        x.store(y, Ordering::Release);
    }
}

/// The claim: the claim zone's slab mutex, tried once, never waited on.
/// Nothing allocates from that zone, so only this module takes it; the
/// master frees it when a worker dies holding it. A holder that keeps it
/// LOCK_STALE_SECS (a worker stuck in a load) is reported once: one that
/// refused this worker at every tick since (`cfm_certs::ClaimWait`).
fn try_claim(w: &mut Worker, log: *mut ngx_log_t) -> bool {
    // SAFETY: the claim zone's slab pool, mapped for this worker's whole life
    unsafe {
        let mtx = ptr::addr_of_mut!((*w.claim_sp).mutex);
        if ngx_shmtx_trylock(mtx) != 0 {
            w.busy.taken();
            return true;
        }
        let lockp = (*mtx).lock;
        let holder = if lockp.is_null() { 0 } else { *lockp };
        if w.busy.refused(holder, mono_secs(), LOCK_STALE_SECS) {
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: pid {} has held the claim over {}s: nothing loads until it lets go",
                holder,
                LOCK_STALE_SECS
            );
        }
        false
    }
}

fn unclaim(w: &Worker) {
    // SAFETY: the claim zone's slab mutex, held by this process
    unsafe { ngx_shmtx_unlock(ptr::addr_of_mut!((*w.claim_sp).mutex)) };
}

/// Waits until no lookup is in `half` (`cfm_certs::readers`): the loader's
/// side, before it writes or zeroes a half. A lookup takes microseconds, so
/// this is a short spin; after READER_WAIT_MS the slots of processes that
/// are gone (a worker that died mid-lookup) are cleared, and a live reader
/// that is still there makes it give up: `Err((live, pid))`. A live reader
/// is never cleared.
fn readers_left(h: &Header, half: u32, log: *mut ngx_log_t) -> Result<(), (usize, u32)> {
    let t = Instant::now();
    loop {
        if h.readers.busy(half, None).live == 0 {
            return Ok(());
        }
        if t.elapsed().as_millis() >= READER_WAIT_MS {
            break;
        }
        std::thread::yield_now();
    }
    let b = h.readers.busy(half, Some(&owner_dead));
    if b.freed > 0 {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: cleared {} reader slot(s) of process(es) gone while in half {} (worker {})",
            b.freed,
            half,
            // SAFETY: nginx's worker number
            unsafe { ngx_worker }
        );
    }
    if b.live == 0 { Ok(()) } else { Err((b.live, b.pid)) }
}

/// A process's start time, in clock ticks since boot (`/proc/<pid>/stat`,
/// field 22), and whether it is a zombie. `Ok(None)`: no such process.
/// `Err`: it could not be read (a process that may be alive).
fn proc_start(pid: u32) -> Result<Option<(u64, bool)>, ()> {
    let path = format!("/proc/{pid}/stat");
    match std::fs::read(&path) {
        Ok(t) => rd::parse_stat(&t).map(Some).ok_or(()),
        Err(e) if e.raw_os_error() == Some(ENOENT) || e.raw_os_error() == Some(ESRCH) => Ok(None),
        Err(_) => Err(()),
    }
}

/// This process's name in a reader slot, 0 when its start time cannot be
/// read (it then takes no slot, and its lookups answer BUSY).
fn own_owner() -> u64 {
    let pid = std::process::id();
    match proc_start(pid) {
        Ok(Some((start, _))) => rd::owner_word(pid, start),
        _ => 0,
    }
}

unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

/// Whether the process a slot names is gone: no such pid, a zombie, or a
/// pid the kernel has given to another process since (its start time
/// differs). Whether the pid exists is kill(pid, 0)'s answer, not /proc's:
/// the unit's ProtectProc=invisible hides another user's processes there
/// (old workers draining after a reload that changed `user`), which must
/// never read as gone. A process that exists but whose /proc entry cannot be
/// read (hidden, or unreadable) counts as alive, the start time unchecked.
fn owner_dead(owner: u64) -> bool {
    let pid = rd::owner_pid(owner);
    let Ok(p) = c_int::try_from(pid) else {
        return false;
    };
    if p <= 0 {
        return false;
    }
    // SAFETY: signal 0 sends nothing; it only asks whether the pid exists
    if unsafe { kill(p, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(ESRCH) {
        return true;
    }
    match proc_start(pid) {
        Ok(Some((start, zombie))) => zombie || start as u32 != rd::owner_start(owner),
        // it exists (kill said so) but /proc does not show it: alive
        Ok(None) | Err(()) => false,
    }
}

/// A half written and not published: zeroed again (an idle half holds no
/// key), and, unless a reload made this worker stale, the file is forgotten
/// so that a later tick parses it again (its content is not marked tried).
fn unpublish(w: &Worker, h: &Header, target: usize, len: usize) {
    // SAFETY: the idle half this process just wrote, under the claim
    unsafe { ptr::write_bytes(w.buf[target] as *mut u8, 0, len) };
    h.len[target].store(0, Ordering::Release);
    h.sum[target].store(fnv64(&[]), Ordering::Release);
    if !stale(w, h) {
        write_id(&h.tried_id, [0; ID_LEN]);
        h.tried_len.store(0, Ordering::Release);
        h.tried_sum.store(0, Ordering::Release);
    }
}

fn run(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    let now = mono_secs();
    if hold_ended(w, h, now) && try_claim(w, log) {
        // another worker may have done it meanwhile
        if hold_ended(w, h, now) && !stale(w, h) {
            reread_held(h);
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: the shrink has lasted {}s (shrink_hold={}s): {} is read again, to be taken",
                now.saturating_sub(h.shrink_since.load(Ordering::Acquire)),
                w.shrink_hold,
                w.shown
            );
            settle(w, h, log);
        }
        unclaim(w);
    }
    callback::fallen(h, w.own, log);
    let mut on_disk = None;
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
            on_disk = Some(id);
            if id != read_id(&h.tried_id) && now >= w.publish_retry_at && try_claim(w, log) {
                // another worker may have just loaded it
                if id != read_id(&h.tried_id) {
                    load(w, h, log, id);
                    if core::mem::take(&mut w.wrote) {
                        settle(w, h, log);
                    }
                }
                unclaim(w);
            }
        }
    }
    if w.callback {
        // a file that is not there is one the store cannot take either
        let taken = on_disk.is_some_and(|id| id == read_id(&h.tried_id))
            && h.tried_loaded.load(Ordering::Acquire) != 0;
        callback::tick(w, h, taken, now, log);
    }
    let generation = cur_gen(h);
    if generation != 0
        && (generation != w.checked_gen
            || w.recheck.get()
            || now.saturating_sub(w.checked_at) >= RECHECK_SECS)
        && try_claim(w, log)
    {
        verify(w, h, log);
        // found damaged (its generation is marked): loaded again at once, not
        // a tick later. Until then this worker answers nothing from it
        if generation == w.bad_gen.get()
            && now >= w.publish_retry_at
            && !stale(w, h)
            && let Some(id) = on_disk
        {
            load(w, h, log, id);
            if core::mem::take(&mut w.wrote) {
                settle(w, h, log);
            }
        }
        unclaim(w);
    }
    // a reader slot this worker could not take at its start (all were live
    // processes', or its start time was unreadable): tried again, once a
    // minute, so a worker is not without lookups for its whole life
    if w.slot.is_none() && now >= w.slot_retry_at {
        w.slot_retry_at = now + 60;
        if w.slot_owner == 0 {
            w.slot_owner = own_owner();
        }
        w.slot = h.readers.claim(w.slot_owner, owner_dead);
        if w.slot.is_some() {
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: this worker took a reader slot: its lookups answer again"
            );
        }
    }
    // an old half whose zeroing a lookup put off (it stayed in it): zeroed
    // once it is left, not only at the next publish into it, which an
    // unchanged file never brings; an idle half holds no key
    let active = cur_active(h);
    if active <= 1
        && h.len[1 - active as usize].load(Ordering::Acquire) != 0
        && now >= w.zero_retry_at
        && try_claim(w, log)
    {
        // under the claim: the current half cannot change meanwhile
        let active = cur_active(h);
        if active <= 1 {
            let idle = 1 - active;
            if h.len[idle as usize].load(Ordering::Acquire) != 0 {
                match readers_left(h, idle, log) {
                    Ok(()) => {
                        zero_half(w, h, idle as usize);
                        ngx_log_error!(
                            NGX_LOG_WARN,
                            log,
                            "ngx_cfm: cfm_certs_shadow: the old half put off is zeroed now"
                        );
                    }
                    Err(_) => w.zero_retry_at = now + (w.interval as u64 / 1000).max(1),
                }
            }
        }
        unclaim(w);
    }
}

/// Zeroes an idle half and its length and sum. Under the claim, with no
/// reader's slot in it (`readers_left`).
fn zero_half(w: &Worker, h: &Header, half: usize) {
    let len = (h.len[half].load(Ordering::Acquire) as usize).min(w.max);
    // SAFETY: an idle half of this process's mapping, under the claim, and
    // no reader's slot names it (the caller's `readers_left`)
    unsafe { ptr::write_bytes(w.buf[half] as *mut u8, 0, len) };
    h.len[half].store(0, Ordering::Release);
    h.sum[half].store(fnv64(&[]), Ordering::Release);
}

/// Whether the store was merged by the shrink guard from the file it last
/// loaded and that shrink has now lasted `shrink_hold=`: the file is then
/// read again (`reread_held`), and its load takes the dump. Nothing reads
/// the file again otherwise, since it does not change; the Lua takes a
/// lasting shrink at its hourly forced `/dumpall`.
fn hold_ended(w: &Worker, h: &Header, now: u64) -> bool {
    let since = h.shrink_since.load(Ordering::Acquire);
    since != 0
        && now.saturating_sub(since) >= w.shrink_hold
        && h.shrink_merged.load(Ordering::Acquire) != 0
        && h.tried_loaded.load(Ordering::Acquire) != 0
        && now >= w.publish_retry_at
}

/// The file is judged again at the next tick: its id and its content hash
/// are forgotten (so the same content loads again), not the content tried
/// (a content that was refused stays refused) nor the reason (a load for a
/// file, which takes the daemon's blob under `blob=on`). `tried_loaded` goes
/// to 0, so `hold_ended` answers no until a load publishes again.
fn reread_held(h: &Header) {
    write_id(&h.tried_id, [0; ID_LEN]);
    h.input_len.store(0, Ordering::Release);
    h.input_sum.store(0, Ordering::Release);
    h.tried_loaded.store(0, Ordering::Release);
}

/// Why a file was not read. `Refused`: the file itself (marked tried with
/// the id given, not read again until it changes). `Io`: may pass (a
/// permission fixed, a descriptor free again, a symlink that goes away):
/// tried again next tick. `Moved`: the file was replaced between the stat
/// and the open: read next tick, nothing said.
enum ReadErr {
    Refused([u64; ID_LEN], String),
    Io(String),
    Moved,
    /// no such file (ENOENT): for the configured file an I/O error like any
    /// other; for the manifest, "no manifest"
    Absent,
}

/// Opens the file without following a symlink or blocking on a FIFO, and
/// reads it if it is the file stat saw, a regular file of `owner=` that
/// only its owner can write, of at most INPUT_MAX bytes, in a directory
/// that only root or `owner=` can write.
///
/// The directory is checked on the descriptor the file is then opened from
/// (`openat`), so it cannot be swapped between the check and the open. Its
/// mode is what stops a replay: the edge's own user (group `cfm`) could
/// otherwise rename an older root-owned dump back in, and every check on
/// the file itself would pass (ROADMAP §4, trust boundary). Only this
/// directory is checked: the guarantee assumes no directory above it is
/// writable by the edge's user either (CFM makes `/var/lib/cfm` `0701
/// root`), or a whole root-owned directory holding an old dump could be
/// renamed into its place. The directory is opened `O_PATH`, so search
/// permission on it is enough, as before (no read). A directory
/// that fails is an I/O error, not a refusal of the file: the fix is a
/// chmod of the directory, which changes nothing in the file's id, so it
/// is tried again each tick (an open and an fstat) and said hourly.
fn read_file(w: &Worker, seen: [u64; ID_LEN]) -> Result<(Vec<u8>, File), ReadErr> {
    let (d, name) = open_dir(w)?;
    let cname = CString::new(name).map_err(|_| ReadErr::Io("a NUL in its name".into()))?;
    // the checked directory goes back with the bytes: the manifest and the
    // blob are read through it (phase 3c), never through the path again
    read_at(w, &d, &cname, Some(seen), INPUT_MAX).map(|b| (b, d))
}

/// The configured file's directory, opened `O_PATH` and checked (owner root
/// or `owner=`, writable by its owner only), and the file's name in it.
fn open_dir(w: &Worker) -> Result<(File, Vec<u8>), ReadErr> {
    let raw = w.path.as_os_str().as_bytes();
    // an absolute path (the directive refuses any other): "/" at least
    let cut = raw.iter().rposition(|&c| c == b'/').unwrap_or(0);
    let (dir, name) = (if cut == 0 { &b"/"[..] } else { &raw[..cut] }, &raw[cut + 1..]);
    if name.is_empty() {
        return Err(ReadErr::Io("names a directory, not a file".into()));
    }
    // the directory itself may be reached through a symlink, as before:
    // what is checked is the directory the descriptor holds
    let d = OpenOptions::new()
        .read(true)
        .custom_flags((O_PATH | O_DIRECTORY) as i32)
        .open(OsStr::from_bytes(dir))
        .map_err(|e| ReadErr::Io(format!("its directory: {e}")))?;
    let dm = d.metadata().map_err(|e| ReadErr::Io(format!("its directory: {e}")))?;
    if dm.uid() != 0 && dm.uid() != w.owner {
        return Err(ReadErr::Io(format!(
            "its directory is owned by uid {}, not root or uid {}",
            dm.uid(),
            w.owner
        )));
    }
    if dm.mode() & 0o022 != 0 {
        return Err(ReadErr::Io(format!(
            "its directory has mode {:o}: writable by others than its owner",
            dm.mode() & 0o7777
        )));
    }
    Ok((d, name.to_vec()))
}

/// Opens `name` in the checked directory `d` without following a symlink
/// or blocking on a FIFO, and reads it if it is a regular file of `owner=`
/// that only its owner can write, of at most `max` bytes, and (with `seen`)
/// the file stat saw.
fn read_at(
    w: &Worker,
    d: &File,
    cname: &CStr,
    seen: Option<[u64; ID_LEN]>,
    max: u64,
) -> Result<Vec<u8>, ReadErr> {
    // SAFETY: a valid descriptor and a NUL-terminated name; the descriptor
    // returned is owned by the File below
    let fd = unsafe {
        openat(
            d.as_raw_fd(),
            cname.as_ptr(),
            O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC as i32,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(ELOOP) => ReadErr::Io("a symlink, not followed".into()),
            Some(ENOENT) => ReadErr::Absent,
            Some(ENXIO) => ReadErr::Refused(seen.unwrap_or_default(), "a socket".into()),
            _ => ReadErr::Io(e.to_string()),
        });
    }
    // SAFETY: a descriptor openat just returned, owned by nothing else
    let mut f = unsafe { File::from_raw_fd(fd) };
    let m = f.metadata().map_err(|e| ReadErr::Io(e.to_string()))?;
    let id = file_id(&m);
    if seen.is_some_and(|s| s != id) {
        return Err(ReadErr::Moved);
    }
    if !m.is_file() {
        return Err(ReadErr::Refused(id, "not a regular file".into()));
    }
    if m.uid() != w.owner || m.mode() & 0o022 != 0 {
        return Err(ReadErr::Refused(
            id,
            format!(
                "owned by uid {} mode {:o}, not uid {} and writable by its owner only",
                m.uid(),
                m.mode() & 0o7777,
                w.owner
            ),
        ));
    }
    if m.len() > max {
        return Err(ReadErr::Refused(id, format!("{} bytes, over {}", m.len(), max)));
    }
    let mut bytes = Vec::with_capacity(m.len() as usize);
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ReadErr::Io(e.to_string()))?;
    if bytes.len() as u64 > max {
        return Err(ReadErr::Refused(id, format!("grew past {} bytes while read", max)));
    }
    Ok(bytes)
}

unsafe extern "C" {
    /// OpenSSL's one-shot SHA-256, from the static libcrypto nginx links
    /// (not deprecated in 3.x). It can fail (a provider fetch, an
    /// allocation): NULL then.
    fn SHA256(d: *const u8, n: usize, md: *mut u8) -> *mut u8;
}

fn sha256(b: &[u8]) -> Option<[u8; 32]> {
    let mut md = [0u8; 32];
    // SAFETY: `b` is readable for its length and `md` holds the 32 bytes
    // SHA256 writes
    let r = unsafe { SHA256(b.as_ptr(), b.len(), md.as_mut_ptr()) };
    (!r.is_null()).then_some(md)
}

type PemPasswordCb = unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int;

unsafe extern "C" {
    // OpenSSL's PEM readers, from the same static libcrypto: the calls
    // lua-nginx-module's parse_pem_cert / parse_pem_priv_key make
    fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut c_void;
    fn BIO_free(b: *mut c_void) -> c_int;
    fn PEM_read_bio_X509_AUX(bp: *mut c_void, x: *mut *mut c_void, cb: Option<PemPasswordCb>, u: *mut c_void) -> *mut c_void;
    fn PEM_read_bio_X509(bp: *mut c_void, x: *mut *mut c_void, cb: Option<PemPasswordCb>, u: *mut c_void) -> *mut c_void;
    fn X509_free(x: *mut c_void);
    fn PEM_read_bio_PrivateKey(bp: *mut c_void, x: *mut *mut c_void, cb: Option<PemPasswordCb>, u: *mut c_void) -> *mut c_void;
    fn EVP_PKEY_free(k: *mut c_void);
    fn ERR_peek_last_error() -> c_ulong;
    fn ERR_clear_error();
}

/// No password, ever: an encrypted key does not parse. lua-nginx-module
/// passes no callback, and OpenSSL's default one then asks a terminal, which
/// a worker has none of; the result is the same, without trying.
unsafe extern "C" fn no_password(_: *mut c_char, _: c_int, _: c_int, _: *mut c_void) -> c_int {
    -1
}

/// OpenSSL 3's `ERR_GET_LIB` / `ERR_GET_REASON` (inline functions, not
/// symbols): a system error is never "no start line".
fn pem_no_start_line(e: c_ulong) -> bool {
    const ERR_SYSTEM_FLAG: c_ulong = 1 << 31;
    const ERR_LIB_PEM: c_ulong = 9;
    const PEM_R_NO_START_LINE: c_ulong = 108;
    e & ERR_SYSTEM_FLAG == 0 && (e >> 23) & 0xFF == ERR_LIB_PEM && e & 0x7F_FFFF == PEM_R_NO_START_LINE
}

/// A memory BIO over `b` (read only), or null.
fn mem_bio(b: &[u8]) -> *mut c_void {
    let Ok(n) = c_int::try_from(b.len()) else {
        return ptr::null_mut();
    };
    // SAFETY: a read-only BIO over `b`, freed before `b` is dropped by
    // every caller
    unsafe { BIO_new_mem_buf(b.as_ptr().cast(), n) }
}

/// lua-nginx-module's `parse_pem_cert`: the first certificate
/// (`PEM_read_bio_X509_AUX`), then every further one until the input ends
/// ("no start line"); any other error refuses the chain.
fn cert_chain_parses(pem: &[u8]) -> bool {
    // SAFETY: OpenSSL's documented calls on a BIO this function owns; every
    // object read is freed
    unsafe {
        ERR_clear_error();
        let bio = mem_bio(pem);
        if bio.is_null() {
            ERR_clear_error();
            return false;
        }
        // no password for an encrypted PEM block either (lua-nginx-module
        // passes none: OpenSSL's default would ask a terminal)
        let x = PEM_read_bio_X509_AUX(bio, ptr::null_mut(), Some(no_password), ptr::null_mut());
        let ok = if x.is_null() {
            false
        } else {
            X509_free(x);
            loop {
                let x = PEM_read_bio_X509(bio, ptr::null_mut(), Some(no_password), ptr::null_mut());
                if x.is_null() {
                    break pem_no_start_line(ERR_peek_last_error());
                }
                X509_free(x);
            }
        };
        BIO_free(bio);
        ERR_clear_error();
        ok
    }
}

/// lua-nginx-module's `parse_pem_priv_key` (`PEM_read_bio_PrivateKey`),
/// with no password.
fn key_parses(pem: &[u8]) -> bool {
    // SAFETY: as in cert_chain_parses
    unsafe {
        ERR_clear_error();
        let bio = mem_bio(pem);
        if bio.is_null() {
            ERR_clear_error();
            return false;
        }
        let k = PEM_read_bio_PrivateKey(bio, ptr::null_mut(), Some(no_password), ptr::null_mut());
        let ok = !k.is_null();
        if ok {
            EVP_PKEY_free(k);
        }
        BIO_free(bio);
        ERR_clear_error();
        ok
    }
}

/// The Lua's `store_pair` check: the certificate chain and the private key
/// both parse (`parse=on`). Not whether the key matches the certificate:
/// the Lua does not check that either.
fn pair_parses(cert: &[u8], key: &[u8]) -> bool {
    !cert.is_empty() && !key.is_empty() && cert_chain_parses(cert) && key_parses(key)
}

/// What this process has parsed, by content (SHA-256 of both lengths, the
/// certificate and the key): each pair is parsed once, not at every load. `begin` at
/// the start of a load keeps the last load's answers as `prev`, so the map
/// holds at most two loads' pairs (earth: ~1050 each).
#[derive(Default)]
struct ParseCache {
    prev: HashMap<[u8; 32], bool>,
    cur: HashMap<[u8; 32], bool>,
}

impl ParseCache {
    fn begin(&mut self) {
        if !self.cur.is_empty() {
            self.prev = core::mem::take(&mut self.cur);
        }
    }
}

impl Worker {
    /// What `parse_mode` asks of a pair.
    fn pair_ok(&self, cert: &[u8], key: &[u8]) -> bool {
        if self.parse_mode >= 2 {
            !cert.is_empty() && !key.is_empty() && callback::load_pair(cert, key).is_some()
        } else {
            pair_parses(cert, key)
        }
    }

    /// `pair_ok`, through the cache.
    fn parses(&self, cert: &[u8], key: &[u8]) -> bool {
        let mut buf = Vec::with_capacity(16 + cert.len() + key.len());
        buf.extend_from_slice(&(cert.len() as u64).to_le_bytes());
        buf.extend_from_slice(&(key.len() as u64).to_le_bytes());
        buf.extend_from_slice(cert);
        buf.extend_from_slice(key);
        let Some(id) = sha256(&buf) else {
            return self.pair_ok(cert, key);
        };
        let mut c = self.parsed.borrow_mut();
        if let Some(&ok) = c.cur.get(&id) {
            return ok;
        }
        let ok = match c.prev.get(&id) {
            Some(&ok) => ok,
            None => self.pair_ok(cert, key),
        };
        c.cur.insert(id, ok);
        ok
    }
}


/// The daemon's blob and manifest (CFM's sslcollector, phase 3c), at fixed
/// names next to the configured file; never a name from the manifest.
const MANIFEST_NAME: &CStr = c"dump.manifest";
const BLOB_NAME: &CStr = c"dump.blob";

/// The manifest as found for one JSON read (phase 3c, step 2: the blob is
/// compared, never loaded).
enum Bind {
    /// no manifest: an older daemon
    None,
    /// refused (its trust checks, not in its format) or not checkable, why
    Bad(String),
    /// it names another JSON (size or sha256): written for a newer JSON
    /// meanwhile, or left by an older daemon
    Unbound,
    /// bound to this JSON; with the manifest's bytes, to tell a write in
    /// progress from a blob that stays wrong
    Bound(Manifest, Vec<u8>),
}

/// Reads the manifest and binds it to `json` (its size and sha256), with the
/// same trust checks as the JSON. Before the parse (it needs the JSON's
/// bytes). For the compare the blob is read after the parse, once the JSON
/// is dropped; with `blob=on` (`from_blob`) it is read while the JSON's
/// bytes are still held (the parse it replaces would hold them too).
fn bind_manifest(w: &Worker, d: &File, json: &[u8]) -> Bind {
    let mb = match read_at(w, d, MANIFEST_NAME, None, MANIFEST_MAX as u64) {
        Ok(b) => b,
        Err(ReadErr::Absent) => return Bind::None,
        Err(ReadErr::Refused(_, e) | ReadErr::Io(e)) => return Bind::Bad(format!("manifest: {e}")),
        Err(ReadErr::Moved) => return Bind::Bad("manifest: moved".into()),
    };
    let Some(m) = parse_manifest(&mb) else {
        return Bind::Bad("manifest: not in its format".into());
    };
    let Some(sum) = sha256(json) else {
        return Bind::Bad("SHA-256 failed".into());
    };
    if m.json_size != json.len() as u64 || m.json_sha256 != sum {
        return Bind::Unbound;
    }
    Bind::Bound(m, mb)
}

/// The blob a bound manifest names, read and checked: its size and sha256,
/// then that it opens at the manifest's version. Otherwise the word for
/// the `loaded` line and why:
/// - `noblob`: the daemon made none (past the JSON reader's limits);
/// - `replaced`: not the manifest's, absent, or newer than it: the
///   daemon's next write (blob first, then manifest, then JSON);
/// - `mismatch`: not the manifest's and older than its unchanged manifest:
///   a blob that stays wrong (a writer's bug, a damaged file), at error;
/// - `differs`: the manifest's bytes, but not a blob at its version;
/// - `bad`: refused (trust checks) or not checkable.
fn read_bound_blob(w: &Worker, d: &File, m: &Manifest, mtext: &[u8]) -> Result<Vec<u8>, (&'static str, String)> {
    let Some((bsize, bsum)) = m.blob else {
        return Err(("noblob", String::new()));
    };
    // not the manifest's blob: a write in progress only if the manifest moved
    // not the manifest's blob. The daemon writes the next blob BEFORE the
    // next manifest, so a blob newer than the manifest (ctime) is a write
    // in progress (`replaced`, quiet: the next load reads both); only a
    // blob older than its unchanged manifest stays wrong (`mismatch`). The
    // times are a diagnosis here, never a trust decision: no verdict that
    // reads a time can be `same`.
    let ctime = |name: &CStr| -> Option<(i64, i64)> {
        let mut p = w.path.clone();
        p.set_file_name(OsStr::from_bytes(name.to_bytes()));
        std::fs::symlink_metadata(&p).ok().map(|m| (m.ctime(), m.ctime_nsec()))
    };
    let not_its = |what: &str| -> (&'static str, String) {
        match read_at(w, d, MANIFEST_NAME, None, MANIFEST_MAX as u64) {
            Ok(again) if again == mtext => match (ctime(BLOB_NAME), ctime(MANIFEST_NAME)) {
                (Some(b), Some(m)) if b < m => ("mismatch", format!("{what}, older than its unchanged manifest")),
                _ => ("replaced", String::new()),
            },
            Ok(_) | Err(ReadErr::Absent | ReadErr::Moved) => ("replaced", String::new()),
            Err(ReadErr::Refused(_, e) | ReadErr::Io(e)) => ("bad", format!("manifest, read again: {e}")),
        }
    };
    let b = match read_at(w, d, BLOB_NAME, None, INPUT_MAX) {
        Ok(b) => b,
        // gone: the daemon removes the older blob before a manifest without
        // one, and writes the next one before the next manifest
        Err(ReadErr::Absent | ReadErr::Moved) => return Err(("replaced", String::new())),
        Err(ReadErr::Refused(_, e) | ReadErr::Io(e)) => return Err(("bad", format!("blob: {e}"))),
    };
    let Some(sum) = sha256(&b) else {
        return Err(("bad", "SHA-256 failed".into()));
    };
    if b.len() as u64 != bsize || sum != bsum {
        return Err(not_its("a blob of another size or sha256"));
    }
    match BlobView::open(&b) {
        Ok(v) if v.version() == m.version.as_slice() => Ok(b),
        Ok(_) => Err(("differs", "the blob is not at the manifest's version".into())),
        Err(e) => Err(("differs", format!("the manifest's blob does not open ({e:?})"))),
    }
}

/// What in the manifest differs from this read: its version, `complete`,
/// `ok` and `fail` (the bytes are compared apart).
fn manifest_differs(m: &Manifest, st: &cfm_certs::BuildStats, version: &[u8], complete: bool) -> Vec<&'static str> {
    let mut why = Vec::new();
    if m.version.as_slice() != version {
        why.push("version");
    }
    if m.complete != complete {
        why.push("complete");
    }
    if m.ok != st.ok as u64 {
        why.push("ok");
    }
    if m.fail != st.fail as u64 {
        why.push("fail");
    }
    why
}

/// The verdict once the daemon's blob is compared with this JSON's own
/// encoding (`mine`, before any merge): `same`, or `differs` said at error.
fn blob_verdict(log: *mut ngx_log_t, ver: &str, theirs: &[u8], mine: Option<&[u8]>, mut why: Vec<&'static str>) -> &'static str {
    let Some(mine) = mine else {
        // this reader's own encoding failed: nothing to say of the daemon's
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} the daemon's blob not compared: this file's own index did not encode",
            ver
        );
        return "bad";
    };
    if mine != theirs {
        why.insert(0, "bytes");
    }
    if why.is_empty() {
        return "same";
    }
    ngx_log_error!(
        NGX_LOG_ERR,
        log,
        "ngx_cfm: cfm_certs_shadow: ver={} the daemon's blob differs from this file's: {}",
        ver,
        why.join(",")
    );
    "differs"
}

/// The names of a blob that do not answer as its tables say, each asked as
/// set_cert would ask for it: an exact name as itself, a wildcard through a
/// host under it. A name set_cert can never reach (a wildcard of one label,
/// a name normalisation changes, over SNI_MAX) is not asked. `verify`'s
/// check of the current half, and `from_blob`'s of the daemon's blob before
/// it is published: the same check, so a published blob never fails it.
/// No copy: lookups on the view only.
fn probe_bad(v: &BlobView<'_>) -> usize {
    let mut bad = 0usize;
    let mut probe = Vec::new();
    for (wild, name, pair) in v.names() {
        probe.clear();
        if wild {
            probe.extend_from_slice(b"cfm-certs-probe.");
        }
        probe.extend_from_slice(name);
        if probe.len() > cfm_certs::SNI_MAX
            || cfm_certs::normalize_name(&probe) != probe
            || (wild && !name.contains(&b'.'))
        {
            continue;
        }
        let got = v.lookup_id(&probe);
        // a wildcard probe may meet an exact entry of that very name; only
        // a miss is wrong there
        if (!wild && got != Some(pair)) || (wild && got.is_none()) {
            bad += 1;
        }
    }
    bad
}

/// Whether `now` names are a shrink against the last `prev` taken: under
/// two thirds, with at least SHRINK_GUARD_MIN before (the Lua's rule).
fn shrunk(prev: u64, now: u64) -> bool {
    prev >= SHRINK_GUARD_MIN && now.saturating_mul(3) < prev.saturating_mul(2)
}

/// The names (exact + wild) of the current half, 0 when there is none or it
/// does not open. Under the claim.
fn current_names(w: &Worker, h: &Header, active: u32) -> u64 {
    if active > 1 {
        return 0;
    }
    let a = active as usize;
    let len = (h.len[a].load(Ordering::Acquire) as usize).min(w.max);
    // SAFETY: the current half of this process's own mapping; only the claim
    // holder writes a half, and this process holds the claim
    let cur = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
    BlobView::open(cur).map_or(0, |v| (v.n_exact() + v.n_wild()) as u64)
}

/// The shrink guard (the Lua's `merge_shrink`, ROADMAP §4, a phase 4
/// prerequisite): whether a COMPLETE dump of `names` names is merged into
/// what is loaded instead of replacing it, because it holds under two
/// thirds of the last one taken and that shrink is younger than
/// `shrink_hold=`. A scan that lost a mount must not strip the edge; a
/// shrink that lasts (accounts moved away) is taken after the hold. The
/// baseline is the last complete dump that replaced (`taken_n`), not the
/// store (a merge never shrinks it, so every later dump would merge again);
/// with none yet, the current store stands in, as in the Lua. The hold's
/// start is kept with the zone, so a reload neither ends nor restarts it.
/// Not when the current half cannot be trusted to merge into (a failed
/// check, `RESEED_CHECK`, or a checksum that fails now): the dump replaces,
/// and the publish keeps the baseline and any hold and says so at error
/// (the phase 4 decision of 2026-12-22, ROADMAP §4: a trusted shrunk store
/// beats an untrusted whole one). Under the claim; writes the hold's
/// start (a header write: the load's `settle` covers it).
fn shrink_held(
    w: &Worker,
    h: &Header,
    log: *mut ngx_log_t,
    ver: &str,
    names: usize,
    active: u32,
    reseed_why: u32,
) -> bool {
    if reseed_why == RESEED_CHECK || active > 1 {
        return false;
    }
    let mut prev = h.taken_n.load(Ordering::Acquire);
    if prev == 0 {
        prev = current_names(w, h, active);
    }
    if !shrunk(prev, names as u64) {
        if !stale(w, h) {
            h.shrink_since.store(0, Ordering::Release);
        }
        return false;
    }
    if trusted_current(w, h, active).is_none() {
        return false;
    }
    let now = mono_secs().max(1);
    let mut since = h.shrink_since.load(Ordering::Acquire);
    if since == 0 || since > now {
        since = now;
        if !stale(w, h) {
            h.shrink_since.store(since, Ordering::Release);
        }
    }
    let held = now - since;
    if held < w.shrink_hold {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} holds {} names, the last taken {}: merged, not replaced (held {}s; taken if it lasts {}s)",
            ver,
            names,
            prev,
            held,
            w.shrink_hold
        );
        true
    } else {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} holds {} names, the last taken {}: the shrink has lasted {}s (shrink_hold={}s): taken",
            ver,
            names,
            prev,
            held,
            w.shrink_hold
        );
        false
    }
}

/// The current half, when it is what the loader wrote (its checksum);
/// `None` otherwise. Under the claim, which keeps every writer out of it for
/// as long as the slice is used.
fn trusted_current<'a>(w: &'a Worker, h: &Header, active: u32) -> Option<&'a [u8]> {
    if active > 1 {
        return None;
    }
    let a = active as usize;
    let len = (h.len[a].load(Ordering::Acquire) as usize).min(w.max);
    // SAFETY: the current half of this process's own mapping; only the claim
    // holder writes a half, and this process holds the claim
    let cur = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
    (fnv64(cur) == h.sum[a].load(Ordering::Acquire)).then_some(cur)
}

/// An INCOMPLETE dump of `names` names (merged, never guarded) ends a hold
/// when it is not a shrink itself, as the Lua resets its timer on any
/// payload that is not one: a mount that comes back between two losses
/// must not leave the first loss's clock running, or the second would be
/// taken at once (adversarial review, 2026-12-20). Under the claim.
fn shrink_seen_incomplete(w: &Worker, h: &Header, names: usize, active: u32) {
    if active > 1 || h.shrink_since.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut prev = h.taken_n.load(Ordering::Acquire);
    if prev == 0 {
        prev = current_names(w, h, active);
    }
    if !shrunk(prev, names as u64) && !stale(w, h) {
        h.shrink_since.store(0, Ordering::Release);
    }
}

/// What a load publishes, from the parse or from the daemon's blob.
struct Built {
    blob: Vec<u8>,
    exact: usize,
    wild: usize,
    st: cfm_certs::BuildStats,
    complete: bool,
    ver: String,
    mode: &'static str,
    /// the `blob=` word: the compare's verdict, or `used` when it is loaded
    side_word: &'static str,
    /// names whose refused entry kept the current pair (keep_old)
    kept: usize,
    /// entries refused because their pair does not parse (parse=on)
    unparsed: usize,
    /// the parse check's time (parse=on): on the JSON path the index build
    /// with the check, on the blob path the check of the blob's pairs only
    parse_ms: Option<u128>,
}

/// Phase 3c step 3 (`blob=on`): the load from the daemon's blob bound to
/// the file just read. It must open (`BlobView::open`, every range
/// checked), be the manifest's (size, sha256) at its version, and hold a
/// name; a complete dump publishes it as it is, an incomplete one is merged
/// into what is loaded as the JSON path does, and checked again. `None`
/// for anything else, said once: the JSON is then parsed as before (and
/// compared).
#[allow(clippy::too_many_arguments)]
fn from_blob(
    w: &Worker,
    h: &Header,
    log: *mut ngx_log_t,
    dir: &File,
    m: &Manifest,
    mtext: &[u8],
    active: u32,
    reseed: bool,
) -> Option<Built> {
    let ver = safe(&m.version);
    let fallback = |why: &str| {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} blob=on: the daemon's blob not used ({}): the file is parsed",
            ver,
            why
        );
    };
    if m.blob.is_none() {
        fallback("the daemon made no blob for this file");
        return None;
    }
    // the Lua's keep_old needs the names of the refused entries, which the
    // daemon's blob does not carry: a complete dump with any, replacing what
    // is loaded, is parsed (the fleet's dumps have none; ROADMAP §4). Known
    // from the manifest alone, before the blob is read.
    if m.fail > 0 && m.complete && active <= 1 {
        fallback(&format!(
            "the dump has refused entries (fail={}): parsed, so that their names keep their current pairs",
            m.fail
        ));
        return None;
    }
    let theirs = match read_bound_blob(w, dir, m, mtext) {
        Ok(b) => b,
        // the daemon's next write began (blob first): a normal race, as
        // quiet as in the compare; the next load reads both
        Err(("replaced", _)) => return None,
        Err((word, why)) => {
            fallback(&if why.is_empty() { word.to_string() } else { format!("{word}: {why}") });
            return None;
        }
    };
    let Ok(v) = BlobView::open(&theirs) else {
        fallback("it does not open");
        return None;
    };
    if v.n_exact() + v.n_wild() == 0 {
        // the JSON path keeps what is loaded on a dump with no usable entry
        return None;
    }
    if theirs.len() > w.max {
        fallback("it is over max=");
        return None;
    }
    // every name answers as the blob's own tables say: the workers' own
    // check (`verify`), so a blob that would fail it is never published
    if probe_bad(&v) != 0 {
        fallback("a name does not answer as its tables say");
        return None;
    }
    // parse=on: every pair of the daemon's blob parses, or the file is
    // parsed, which refuses the names of the pairs that do not (keep_old).
    // Its time is the loaded line's parse_ms= (here the check alone: the
    // index is the daemon's; on the JSON path the build with the check),
    // "-" only when parse= is off
    let t_parse = Instant::now();
    if w.parse_on {
        for i in 0..v.n_pairs() {
            if let Some((c, k)) = v.pair(i)
                && !w.parses(c, k)
            {
                fallback("parse=on: a pair does not parse");
                return None;
            }
        }
    }
    let parse_ms = w.parse_on.then(|| t_parse.elapsed().as_millis());
    let st = cfm_certs::BuildStats {
        ok: m.ok as usize,
        fail: m.fail as usize,
    };
    // a complete dump that shrank is merged like an incomplete one (the
    // shrink guard); `reseed` is false here (only a load for a new file
    // takes the blob)
    let names = v.n_exact() + v.n_wild();
    if !m.complete {
        shrink_seen_incomplete(w, h, names, active);
    }
    let hold = m.complete && !reseed && shrink_held(w, h, log, &ver, names, active, RESEED_NONE);
    if (!m.complete || hold) && active <= 1 && !reseed {
        let a = active as usize;
        let len = (h.len[a].load(Ordering::Acquire) as usize).min(w.max);
        // SAFETY: the current half of this process's own mapping; only the
        // claim holder writes a half, and this process holds the claim
        let cur = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
        if fnv64(cur) != h.sum[a].load(Ordering::Acquire) {
            fallback("a merge, and the current blob fails its check");
            return None;
        }
        let Ok(cv) = BlobView::open(cur) else {
            fallback("a merge, and the current blob does not open");
            return None;
        };
        let mut ix = Index::from_blob(&cv);
        ix.merge(Index::from_blob(&v));
        let Ok(blob) = cfm_certs::encode(&ix) else {
            fallback("the merge does not encode");
            return None;
        };
        if cfm_certs::self_check(&ix, &blob) != Ok(0) {
            fallback("the merge does not answer as its index");
            return None;
        }
        return Some(Built {
            exact: ix.exact.len(),
            wild: ix.wild.len(),
            blob,
            st,
            complete: m.complete,
            ver,
            mode: if hold { "merge_shrink" } else { "merge" },
            side_word: "used",
            kept: 0,
            unparsed: 0,
            parse_ms,
        });
    }
    let (exact, wild) = (v.n_exact(), v.n_wild());
    Some(Built {
        exact,
        wild,
        blob: theirs,
        st,
        complete: m.complete,
        ver,
        mode: "replace",
        side_word: "used",
        kept: 0,
        unparsed: 0,
        parse_ms,
    })
}

/// Reads, checks and publishes one file. Under the claim; no lookup is
/// waited for but those still in a half it writes or zeroes. `seen` is the file as stat saw it.
fn load(w: &mut Worker, h: &Header, log: *mut ngx_log_t, seen: [u64; ID_LEN]) {
    let t = Instant::now();
    let (bytes, dir) = match read_file(w, seen) {
        Ok(bd) => {
            w.read_err = None;
            bd
        }
        Err(ReadErr::Moved) => return,
        // gone between the stat and the open: a rename in progress
        Err(ReadErr::Absent) => return,
        Err(ReadErr::Refused(_, _)) if stale(w, h) => return,
        Err(ReadErr::Refused(id, e)) => {
            w.wrote = true;
            write_id(&h.tried_id, id);
            h.tried_loaded.store(0, Ordering::Release);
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
    if stale(w, h) {
        return;
    }
    w.wrote = true;
    write_id(&h.tried_id, seen);
    h.tried_loaded.store(0, Ordering::Release);
    let active = cur_active(h);
    let input_len = bytes.len() as u64;
    // the parse mode is part of what was loaded: the same content under the
    // other mode loads again (Header::parse_mode)
    let input_sum = fnv64(&bytes) ^ PARSE_SALT.wrapping_mul(u64::from(w.parse_mode));
    // the same content renamed in again (or only re-stamped): no parse
    if active != NONE
        && input_len == h.input_len.load(Ordering::Acquire)
        && input_sum == h.input_sum.load(Ordering::Acquire)
    {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: {} changed name or time, not content: kept",
            w.shown
        );
        // the blob IS this file's content: nothing left to reseed
        if !stale(w, h) {
            h.tried_loaded.store(1, Ordering::Release);
            h.reseed.store(RESEED_NONE, Ordering::Release);
        }
        return;
    }
    // content a parse was already started on and did not publish (refused,
    // or the worker died in it): not again until the content changes
    if input_len == h.tried_len.load(Ordering::Acquire)
        && input_sum == h.tried_sum.load(Ordering::Acquire)
    {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: {} holds content already tried: skipped",
            w.shown
        );
        return;
    }
    if stale(w, h) {
        return;
    }
    h.tried_len.store(input_len, Ordering::Release);
    h.tried_sum.store(input_sum, Ordering::Release);
    // phase 3c step 2: the daemon's manifest bound to this JSON (its sha256
    // needs the bytes), its blob read after the parse and compared, never
    // loaded. `blob_ms`: the manifest, the JSON's sha256, the blob's read,
    // sha256 and open: the part of step 3 that replaces the parse (a lower
    // bound: the JSON's read stays, and an incomplete dump's merge)
    let side_t = Instant::now();
    let bind = bind_manifest(w, &dir, &bytes);
    let mut side_ms = side_t.elapsed().as_millis();
    let reseed_why = h.reseed.load(Ordering::Acquire);
    let reseed = reseed_why != RESEED_NONE;
    if w.parse_on {
        w.parsed.borrow_mut().begin();
    }
    let reason = match reseed_why {
        RESEED_RELOAD => "reload",
        RESEED_CHECK => "check",
        _ => "file",
    };
    // phase 3c step 3: with `blob=on`, a blob bound to this file replaces
    // the parse; anything else (no manifest, unbound, a check that fails,
    // no usable entry) parses the JSON as before, which then compares
    // Only a load for a new file (reason=file) takes it: a reload's or a
    // failed check's reseed parses the file, so each reload compares the
    // daemon's blob again under blob=on too, and a blob a worker's check
    // found bad is never published twice in a row.
    let from = if !w.blob_on || reseed {
        None
    } else if let Bind::Bound(m, mtext) = &bind {
        let t3 = Instant::now();
        let r = from_blob(w, h, log, &dir, m, mtext, active, reseed);
        side_ms += t3.elapsed().as_millis();
        r
    } else {
        if matches!(bind, Bind::None) {
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: blob=on, but no dump.manifest next to {} (a CFM without the writer): the file is parsed",
                w.shown
            );
        }
        None
    };
    let built = match from {
        Some(b) => {
            drop(bytes);
            b
        }
        None => {
            let dump = match cfm_certs::parse_dump(&bytes, cfm_certs::Limits::default()) {
                Ok(d) => d,
                Err(e) => {
                    ngx_log_error!(
                        NGX_LOG_ERR,
                        log,
                        "ngx_cfm: cfm_certs_shadow: refused {}: {} (kept what is loaded)",
                        w.shown,
                        e
                    );
                    // the case step 3 must never meet unseen: a blob from the
                    // daemon for a JSON this reader refuses
                    if let Bind::Bound(m, _) = &bind
                        && m.blob.is_some()
                    {
                        ngx_log_error!(
                            NGX_LOG_ERR,
                            log,
                            "ngx_cfm: cfm_certs_shadow: the daemon's manifest is bound to the refused {} and names a blob (blob=differs)",
                            w.shown
                        );
                    }
                    return;
                }
            };
            drop(bytes);
            let complete = dump.complete;
            let ver = safe(dump.version.as_bytes());
            let dump_version = dump.version.as_bytes().to_vec();
            // parse=on: every shape-good entry is parsed, in the dump's order
            // (the Lua's store_pair); the index stays the shape check's (the
            // daemon's blob must equal it) and `checked` says what the parse
            // changes
            let t_parse = Instant::now();
            let (mut new, st, mut failed, checked) = if w.parse_on {
                let wr: &Worker = w;
                let mut check = |p: &cfm_certs::Pair| wr.parses(p.cert_pem.as_bytes(), p.key_pem.as_bytes());
                let (a, b, c, d) = Index::build_owned_checked(dump, &mut check);
                (a, b, c, Some(d))
            } else {
                let (a, b, c) = Index::build_owned_failed(dump);
                (a, b, c, None)
            };
            let parse_ms = if w.parse_on { Some(t_parse.elapsed().as_millis()) } else { None };
            // the verdict, or the daemon's blob still to compare once this JSON's
            // own encoding exists (a complete dump: the blob published below, not
            // a second encode; otherwise now, before any merge; and before a
            // shrink guard's merge or a keep_old, which encode this dump alone
            // for it then)
            let mut pending: Option<(Vec<u8>, Vec<&'static str>)> = None;
            let mut side_word: &'static str = match bind {
                Bind::None => "none",
                Bind::Unbound => "unbound",
                Bind::Bad(e) => {
                    ngx_log_error!(
                        NGX_LOG_WARN,
                        log,
                        "ngx_cfm: cfm_certs_shadow: ver={} the daemon's blob not compared: {}",
                        ver,
                        e
                    );
                    "bad"
                }
                Bind::Bound(m, mtext) => {
                    let t2 = Instant::now();
                    let r = read_bound_blob(w, &dir, &m, &mtext);
                    side_ms += t2.elapsed().as_millis();
                    match r {
                        Ok(b) => {
                            pending = Some((b, manifest_differs(&m, &st, &dump_version, complete)));
                            "pending"
                        }
                        Err((word, why)) => {
                            if word == "bad" {
                                ngx_log_error!(
                                    NGX_LOG_WARN,
                                    log,
                                    "ngx_cfm: cfm_certs_shadow: ver={} the daemon's blob not compared: {}",
                                    ver,
                                    why
                                );
                            } else if !why.is_empty() {
                                ngx_log_error!(
                                    NGX_LOG_ERR,
                                    log,
                                    "ngx_cfm: cfm_certs_shadow: ver={} the daemon's blob ({}): {}",
                                    ver,
                                    word,
                                    why
                                );
                            }
                            word
                        }
                    }
                }
            };
            if (!complete || (st.ok == 0 && active != NONE))
                && let Some((theirs, why)) = pending.take()
            {
                let mine = cfm_certs::encode(&new).ok();
                side_word = blob_verdict(log, &ver, &theirs, mine.as_deref(), why);
            }
            if st.ok == 0 && active != NONE {
                // the Lua changes nothing when no entry is stored (mode=none)
                ngx_log_error!(
                    NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_certs_shadow: ver={} holds no usable entry (fail={}): kept what is loaded (blob={})",
                    ver,
                    st.fail,
                    side_word
                );
                return;
            }
            // parse=on: a pair OpenSSL does not parse is refused, as the Lua's
            // store_pair refuses it; its names join the refused ones, so that
            // keep_old below keeps their current pairs. The daemon's blob is
            // this dump's alone: compared first.
            let mut n_unparsed = 0usize;
            // every refused entry counts, also one a later entry of the same
            // name made good again (the maps then say nothing)
            if let Some(ck) = checked
                && ck.refused > 0
            {
                n_unparsed = ck.refused;
                if !ck.is_empty()
                    && let Some((theirs, why)) = pending.take()
                {
                    let mine = cfm_certs::encode(&new).ok();
                    side_word = blob_verdict(log, &ver, &theirs, mine.as_deref(), why);
                }
                let bad = ck.apply(&mut new);
                let n_bad = bad.exact.len() + bad.wild.len();
                let shown: Vec<String> = bad.exact.iter().chain(&bad.wild).take(5).map(|n| safe(n)).collect();
                ngx_log_error!(
                    NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_certs_shadow: ver={} parse=on: {} entries refused, their pair does not parse ({}); {} names have no other entry: {}{}",
                    ver,
                    n_unparsed,
                    if w.parse_mode >= 2 {
                        "as the Lua's store_pair, or the key is not the certificate's, which the Lua takes"
                    } else {
                        "as the Lua's store_pair"
                    },
                    n_bad,
                    shown.join(" "),
                    if n_bad > 5 { " ..." } else { "" }
                );
                failed.exact.extend(bad.exact);
                failed.wild.extend(bad.wild);
                if new.is_empty() && active != NONE {
                    // the Lua changes nothing when no entry is stored
                    ngx_log_error!(
                        NGX_LOG_WARN,
                        log,
                        "ngx_cfm: cfm_certs_shadow: ver={} holds no usable entry (every pair refused): kept what is loaded (blob={})",
                        ver,
                        side_word
                    );
                    return;
                }
            }
            // the Lua's keep_old (for what this store refuses: a missing PEM or
            // the wrong shape; the Lua also refuses a pair OpenSSL cannot
            // parse, ROADMAP §4): a name whose entry was refused keeps the pair
            // the current half holds for it, rather than going to nginx's
            // default certificate. From a half the loader wrote only (not
            // after a failed check). The daemon's blob is this dump's alone:
            // compared first.
            // Only the kept pairs are copied (a refused name the current half
            // does not hold costs a lookup); the daemon's blob is compared with
            // this dump's own encoding only when something will be kept.
            let mut n_kept = 0usize;
            if !failed.is_empty()
                && reseed_why != RESEED_CHECK
                && let Some(cur) = trusted_current(w, h, active)
                && let Ok(cv) = BlobView::open(cur)
            {
                let any = failed.exact.iter().any(|n| !new.exact.contains_key(n) && cv.get(false, n).is_some())
                    || failed.wild.iter().any(|n| !new.wild.contains_key(n) && cv.get(true, n).is_some());
                if any {
                    if let Some((theirs, why)) = pending.take() {
                        let mine = cfm_certs::encode(&new).ok();
                        side_word = blob_verdict(log, &ver, &theirs, mine.as_deref(), why);
                    }
                    // parse=on: a current pair is kept only if it parses (one
                    // loaded under parse=off may not)
                    let wr: &Worker = w;
                    let mut accept = |c: &[u8], k: &[u8]| !wr.parse_on || wr.parses(c, k);
                    let kept = new.keep_old_from_blob(&failed, &cv, &mut accept);
                    n_kept = kept.len();
                    if n_kept > 0 {
                        let shown: Vec<String> = kept.iter().take(5).map(|n| safe(n)).collect();
                        ngx_log_error!(
                            NGX_LOG_WARN,
                            log,
                            "ngx_cfm: cfm_certs_shadow: ver={} fail={}: {} names keep their current pair (keep_old): {}{}",
                            ver,
                            st.fail + n_unparsed,
                            kept.len(),
                            shown.join(" "),
                            if kept.len() > 5 { " ..." } else { "" }
                        );
                    }
                }
            }
            if !complete {
                shrink_seen_incomplete(w, h, new.exact.len() + new.wild.len(), active);
            }
            // during a hold, a reload's reseed merges an incomplete dump too:
            // the merged store holds names the file lacks, and a reload must
            // not drop them (independent review, 2026-12-20). An incomplete
            // file that is not a shrink has ended the hold just above
            // (`shrink_seen_incomplete`), and then replaces as without one,
            // as the Lua's new workers seed from the file; under 3b a merged
            // store is not clean, so the Lua serves its own then.
            let held_reload = reseed_why == RESEED_RELOAD
                && h.shrink_since.load(Ordering::Acquire) != 0
                && cur_flags(h) & LOOKUP_FLAG_MERGED != 0;
            // a complete dump that shrank is merged (the shrink guard), after
            // a reload too: the hold is kept with the zone
            let hold = complete
                && shrink_held(w, h, log, &ver, new.exact.len() + new.wild.len(), active, reseed_why);
            // the daemon's blob is this dump's alone: compared before the merge
            if hold && let Some((theirs, why)) = pending.take() {
                let mine = cfm_certs::encode(&new).ok();
                side_word = blob_verdict(log, &ver, &theirs, mine.as_deref(), why);
            }
            // an incomplete dump is merged into what is loaded, as the Lua's
            // merge_incomplete does: a name it lacks keeps its pair. Not after a
            // reload or a failed check (`reseed`), and only from a half that is
            // what the loader wrote: a damaged one would be carried into a blob
            // with a fresh checksum. Otherwise the dump replaces.
            let (ix, mode) = if (!complete && active <= 1 && (!reseed || held_reload)) || hold {
                let a = active as usize;
                let len = (h.len[a].load(Ordering::Acquire) as usize).min(w.max);
                // SAFETY: the current half of this process's own mapping; only the
                // claim holder writes a half, and this process holds the claim
                let cur = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
                let trusted = fnv64(cur) == h.sum[a].load(Ordering::Acquire);
                match BlobView::open(cur) {
                    Ok(v) if trusted => {
                        let mut ix = Index::from_blob(&v);
                        ix.merge(new);
                        (ix, if hold { "merge_shrink" } else { "merge" })
                    }
                    _ => {
                        ngx_log_error!(
                            NGX_LOG_ERR,
                            log,
                            "ngx_cfm: cfm_certs_shadow: ver={} complete={}: the current blob fails its check, replaced instead of merged",
                            ver,
                            u8::from(complete)
                        );
                        (new, "replace")
                    }
                }
            } else {
                (new, "replace")
            };
            let blob = cfm_certs::encode(&ix);
            // a complete dump replaces: `ix` is this JSON's own index, and its
            // encoding the one the daemon's blob must equal
            if let Some((theirs, why)) = pending.take() {
                side_word = blob_verdict(log, &ver, &theirs, blob.as_ref().ok().map(|b| b.as_slice()), why);
            }
            let blob = match blob {
                Ok(b) => b,
                Err(e) => {
                    ngx_log_error!(
                        NGX_LOG_ERR,
                        log,
                        "ngx_cfm: cfm_certs_shadow: ver={} refused: {:?}",
                        ver,
                        e
                    );
                    return;
                }
            };
            match cfm_certs::self_check(&ix, &blob) {
                Ok(0) => {}
                Ok(bad) => {
                    ngx_log_error!(
                        NGX_LOG_ERR,
                        log,
                        "ngx_cfm: cfm_certs_shadow: ver={} refused: the blob does not answer as the index ({} mismatches)",
                        ver,
                        bad
                    );
                    return;
                }
                Err(e) => {
                    ngx_log_error!(
                        NGX_LOG_ERR,
                        log,
                        "ngx_cfm: cfm_certs_shadow: ver={} refused: the blob does not open ({:?})",
                        ver,
                        e
                    );
                    return;
                }
            }
            Built {
                exact: ix.exact.len(),
                wild: ix.wild.len(),
                blob,
                st,
                complete,
                ver,
                mode,
                side_word,
                kept: n_kept,
                unparsed: n_unparsed,
                parse_ms,
            }
        }
    };
    let Built {
        exact: n_exact,
        wild: n_wild,
        blob,
        st,
        complete,
        ver,
        mode,
        side_word,
        kept,
        unparsed,
        parse_ms,
    } = built;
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
    // a reload during the parse: the new configuration's workers decide
    if stale(w, h) {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} not published: the configuration was reloaded meanwhile",
            ver
        );
        return;
    }
    let target: usize = if active == 0 { 1 } else { 0 };
    // 2^56 publishes: never in practice, but a generation must never repeat
    // (a lookup trusts a generation it found good)
    if cur_gen(h) >= rd::GEN_MAX {
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} not published: the generation is at its limit (restart the edge for a new zone)",
            ver
        );
        return;
    }
    // a lookup of an older generation may still be in the idle half (its
    // zeroing after the last publish was put off for it): wait it out, or
    // give the publish up and try again later. Nothing is written yet.
    if let Err((live, pid)) = readers_left(h, target as u32, log) {
        let now = mono_secs();
        w.publish_fails = w.publish_fails.saturating_add(1);
        // back off: a reader that stays (wedged, alive) would otherwise
        // cost a full parse every tick
        let wait = (w.interval as u64 / 1000)
            .max(1)
            .saturating_mul(1u64 << (w.publish_fails - 1).min(6))
            .min(LOCK_STALE_SECS);
        w.publish_retry_at = now + wait;
        // the file is read again then: its content is not marked tried
        if !stale(w, h) {
            write_id(&h.tried_id, [0; ID_LEN]);
            h.tried_len.store(0, Ordering::Release);
            h.tried_sum.store(0, Ordering::Release);
        }
        if now.saturating_sub(w.publish_said_at) >= STAT_LOG_SECS || w.publish_fails == 1 {
            w.publish_said_at = now;
            ngx_log_error!(
                NGX_LOG_WARN,
                log,
                "ngx_cfm: cfm_certs_shadow: ver={} not published: {} reader(s) stayed in the idle half {}ms (pid {}; {} in a row, next try in {}s)",
                ver,
                live,
                READER_WAIT_MS,
                pid,
                w.publish_fails,
                wait
            );
        }
        return;
    }
    let prev = (h.len[target].load(Ordering::Acquire) as usize).min(w.max);
    // while the half is written its length is the larger of the two: if
    // this process dies half way, the next write zeroes all of it
    h.len[target].store(prev.max(blob.len()) as u64, Ordering::Release);
    // SAFETY: the idle half, w.max bytes of this process's mapping of the
    // zone. No process reads it: only the claim holder (this process) writes
    // a half, verify reads the current one under the claim, and no reader's
    // slot names it (`readers_left` just now; a reader enters only the
    // current half, `cfm_certs_lookup_v1`). The rest of the half, up to
    // what was there, is zeroed: no old key stays behind the new blob.
    unsafe {
        let dst = w.buf[target] as *mut u8;
        ptr::copy_nonoverlapping(blob.as_ptr(), dst, blob.len());
        if prev > blob.len() {
            ptr::write_bytes(dst.add(blob.len()), 0, prev - blob.len());
        }
    }
    h.len[target].store(blob.len() as u64, Ordering::Release);
    h.sum[target].store(fnv64(&blob), Ordering::Release);
    // a reload during the write: the new configuration's workers decide
    // (the master's decision is not overwritten)
    if stale(w, h) {
        unpublish(w, h, target, blob.len());
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_certs_shadow: ver={} not published: the configuration was reloaded meanwhile",
            ver
        );
        return;
    }
    w.publish_fails = 0;
    w.publish_retry_at = 0;
    // the flags go with the generation and the half in the one state word:
    // a lookup reads the three of one publish, and a loader killed before
    // the store leaves the old publish whole
    let mut flags = 0;
    // merge and merge_shrink: the content is not the file's alone. A pair
    // keep_old kept is said by `kept_any` (a reload re-reads it) and not
    // here: the Lua refuses that name itself (unclean), and a flag would stop
    // 3a and 3b for every name of the node
    if mode != "replace" {
        flags |= LOOKUP_FLAG_MERGED;
    }
    if !complete {
        flags |= LOOKUP_FLAG_INCOMPLETE;
    }
    // a shape refusal (which the Lua may not share); a parse refusal is the
    // Lua's own (it refuses the same pair, per name)
    if st.fail > 0 {
        flags |= LOOKUP_FLAG_PARTIAL;
    }
    // the flip: one store. SeqCst, against the readers' pins
    // (`cfm_certs::readers`): a lookup that pinned the old word after this
    // store sees it changed and reads again; one that pinned it before is
    // seen by `readers_left` below, before the old half is zeroed. Only the
    // claim holder stores the state, so the load and store need no CAS.
    let generation = cur_gen(h) + 1;
    h.state.store(rd::pack(generation, flags, target as u32), Ordering::SeqCst);
    // the header's bookkeeping right after the flip, before the zeroing
    // below (milliseconds for tens of MB). An old worker past its last
    // `stale` check may write it over a reload's decision: `settle` then
    // applies the decision again, before the claim is let go
    h.input_len.store(input_len, Ordering::Release);
    h.input_sum.store(input_sum, Ordering::Release);
    h.tried_len.store(0, Ordering::Release);
    h.tried_sum.store(0, Ordering::Release);
    h.tried_loaded.store(1, Ordering::Release);
    h.reseed.store(RESEED_NONE, Ordering::Release);
    // a complete dump that replaced is the shrink guard's new baseline, and
    // ends any hold. Not one that is itself a shrink and replaced only
    // because the half before it could not be trusted (a failed check, or a
    // checksum that fails: that half is still whole here, zeroed below): it
    // keeps the old baseline and hold, and is said
    if mode == "replace" {
        let n = (n_exact + n_wild) as u64;
        // with no baseline yet the store before it stands in, as in
        // `shrink_held` (its half is still whole here)
        let prev = match h.taken_n.load(Ordering::Acquire) {
            0 => current_names(w, h, active),
            t => t,
        };
        if shrunk(prev, n)
            && (reason == "check" || (active <= 1 && trusted_current(w, h, active).is_none()))
        {
            ngx_log_error!(
                NGX_LOG_ERR,
                log,
                "ngx_cfm: cfm_certs_shadow: ver={} gen={} replaced the store with {} names, the last taken {}: the blob before it failed its check, so there was nothing trusted to merge the missing names from",
                ver,
                generation,
                n,
                prev
            );
            // the stand-in is the baseline now, or the next shrunk dump
            // would be measured against this small store
            h.taken_n.store(prev, Ordering::Release);
        } else if complete {
            h.taken_n.store(n, Ordering::Release);
            h.shrink_since.store(0, Ordering::Release);
        }
    }
    h.shrink_merged.store(u32::from(mode == "merge_shrink"), Ordering::Release);
    h.kept_any.store(u32::from(kept > 0), Ordering::Release);
    h.parse_mode.store(w.parse_mode, Ordering::Release);
    callback::let_go(h, &blob, log);
    // the half that was current is idle now: clear it, so a site the new
    // blob dropped leaves no key behind, once the lookups still in it have
    // left (no new one enters it: they pin the new word). One that stays
    // puts the zeroing off: the half keeps its length, and the next publish
    // into it zeroes it whole (above) once it is left.
    if active <= 1 {
        let old = active as usize;
        match readers_left(h, active, log) {
            Ok(()) => zero_half(w, h, old),
            Err((live, pid)) => {
                ngx_log_error!(
                    NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_certs_shadow: gen={} the old half is not zeroed yet: {} reader(s) stayed in it {}ms (pid {}); a later tick zeroes it",
                    generation,
                    live,
                    READER_WAIT_MS,
                    pid
                );
            }
        }
    }
    // the same words as the Lua's "[sslcollector] ingest" line, to compare
    ngx_log_error!(
        NGX_LOG_WARN,
        log,
        "ngx_cfm: cfm_certs_shadow: loaded ver={} complete={} mode={} exact={} wild={} ok={} fail={} pairs={} bytes={} gen={} ms={} reason={} blob={} blob_ms={} kept={} parse_ms={}",
        ver,
        u8::from(complete),
        mode,
        n_exact,
        n_wild,
        // as the Lua's ingest line counts them: a parse refusal is a fail
        st.ok.saturating_sub(unparsed),
        st.fail + unparsed,
        BlobView::open(&blob).map_or(0, |v| v.n_pairs()),
        blob.len(),
        generation,
        t.elapsed().as_millis(),
        reason,
        side_word,
        side_ms,
        kept,
        parse_ms.map_or_else(|| "-".to_string(), |m| m.to_string())
    );
}

/// Checks the current blob as this worker sees it. Under the claim (no half
/// is written meanwhile; no lookup's pin is needed). A failed
/// check forgets the file and its content, so the load after it builds the
/// blob again from the file.
fn verify(w: &mut Worker, h: &Header, log: *mut ngx_log_t) {
    let t = Instant::now();
    // one load: the generation and the half of one publish (only the claim
    // holder publishes, and this process holds the claim)
    let s = h.state.load(Ordering::SeqCst);
    let generation = rd::generation(s);
    let active = if rd::half(s) > 1 { NONE } else { rd::half(s) };
    w.checked_gen = generation;
    w.checked_at = mono_secs();
    w.recheck.set(false);
    if active > 1 {
        return;
    }
    let a = active as usize;
    let len = h.len[a].load(Ordering::Acquire) as usize;
    let (ok, sum_ok, detail) = if len > w.max {
        (false, false, format!("bad length {len}"))
    } else {
        // SAFETY: the current half of this process's own mapping, written
        // before `active` named it; only the claim holder writes a half, and
        // this process holds the claim
        let b = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
        let sum_ok = fnv64(b) == h.sum[a].load(Ordering::Acquire);
        match BlobView::open(b) {
            Err(e) => (false, sum_ok, format!("open: {e:?}")),
            Ok(v) => {
                let bad = probe_bad(&v);
                (
                    bad == 0,
                    sum_ok,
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
        }
    };
    if ok && sum_ok {
        // a generation is one publish: found good here, a lookup may open it
        // without the full check
        w.good_gen.set(generation);
        if w.bad_gen.get() == generation {
            w.bad_gen.set(0);
        }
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
        // the load after this reads the file again and replaces the bad half; until
        // then a lookup answers BAD_BLOB for this generation (the 10-minute
        // recheck revokes a generation found good before)
        w.bad_gen.set(generation);
        if w.good_gen.get() == generation {
            w.good_gen.set(0);
        }
        let old = stale(w, h);
        if !old {
            forget(h, RESEED_CHECK);
        }
        ngx_log_error!(
            NGX_LOG_ERR,
            log,
            "ngx_cfm: cfm_certs_shadow: worker {} check FAILED gen={} sum={} {}: {}",
            // SAFETY: nginx's worker number
            unsafe { ngx_worker },
            generation,
            if sum_ok { "ok" } else { "bad" },
            detail,
            if old {
                "left to the new configuration's workers"
            } else {
                "reloading from the file"
            }
        );
    }
}

/// From the module's exit_process: gives this worker's reader slot back.
/// The Worker itself is left (the process ends).
///
/// # Safety
/// In the worker's own thread.
pub unsafe fn exit_worker() {
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return;
    }
    // SAFETY: the Worker lives for the process's whole life
    let w = unsafe { &*w };
    if let Some(slot) = w.slot {
        // SAFETY: the zone's header, mapped for this process's life
        unsafe { (*w.header).readers.release(slot, w.slot_owner) };
    }
}

/// For init_process's "nothing set up" line.
pub fn configured(mcf: Option<&MainConf>) -> bool {
    mcf.is_some_and(|m| !m.zone.is_null())
}

/// What `cfm_certs_lookup_v1` fills: C layout, for LuaJIT's FFI (CFM's
/// sslcollector.lua declares the same struct; 32 bytes). Lengths are of what
/// was written to the caller's buffer, in this order: the store's version,
/// the matched entry's name, the certificate PEM, the key PEM (only when
/// asked); or, when the buffer is too small (`LOOKUP_SHORT`), of what it
/// needs. A change to this struct or to the call is a new symbol (`_v2`), so
/// a Lua built for one never meets the other: it resolves the symbol by name
/// and an older binary simply lacks the newer one.
#[repr(C)]
pub struct CfmCertsAnswerV1 {
    /// the store's generation the answer came from (one per publish)
    pub generation: u64,
    pub version_len: u32,
    /// the matched entry's name as stored: the exact name, or a wildcard's
    /// suffix without `*.`
    pub name_len: u32,
    pub cert_len: u32,
    pub key_len: u32,
    /// LOOKUP_KIND_*
    pub kind: u32,
    /// LOOKUP_FLAG_*
    pub flags: u32,
}

const _: () = assert!(core::mem::size_of::<CfmCertsAnswerV1>() == 32);

/// `cfm_certs_lookup_v1`'s results. Anything but HIT and MISS is "not
/// asked": the caller answers from its own store.
pub const LOOKUP_HIT: c_int = 1;
pub const LOOKUP_MISS: c_int = 0;
/// no `cfm_certs_shadow` in this process, not a worker, or a worker whose
/// init_process has not run yet (lua's init_worker runs before ngx_cfm's)
pub const LOOKUP_NOT_CONFIGURED: c_int = -1;
/// no answer now: this worker has no reader slot (said at its start), or
/// the store changed under every try to pin it (a publish storm). Since
/// the lock-free reader a lookup never meets another's or a publish's lock.
pub const LOOKUP_BUSY: c_int = -2;
/// nothing loaded yet
pub const LOOKUP_EMPTY: c_int = -3;
/// the buffer is too small: the lengths say what it needs
pub const LOOKUP_SHORT: c_int = -4;
/// the current blob does not open (its checks failed), or this process found
/// its generation bad (its `verify` failed: the sum, or a name the blob
/// answers wrongly, even if it opens): the next load rebuilds it
pub const LOOKUP_BAD_BLOB: c_int = -5;
/// a null `out`, a null `sni` / `buf` with a non-zero length, or an unknown
/// `opts` bit
pub const LOOKUP_BAD_ARGS: c_int = -6;

/// `opts` bit: copy the key PEM too (3b serves it; 3a compares without it)
pub const LOOKUP_OPT_KEY: c_int = 1;
/// `opts` bit: copy no PEM, only the version and the matched name (3b's
/// cache hit: the Lua holds the pair's digests and objects). With
/// `LOOKUP_OPT_KEY` too it is BAD_ARGS. An older cfm-edge answers BAD_ARGS
/// for it (an unknown bit): a reason for the Lua to serve.
pub const LOOKUP_OPT_NO_PEM: c_int = 2;
/// `kind`
pub const LOOKUP_KIND_NONE: u32 = 0;
pub const LOOKUP_KIND_EXACT: u32 = 1;
pub const LOOKUP_KIND_WILD: u32 = 2;
/// `flags` bits: the current blob is not a complete dump's whole content,
/// where the Lua may legitimately differ (a caller skips the comparison on
/// any bit, so a later bit needs no new symbol): MERGED, an incomplete dump
/// merged into what was loaded; INCOMPLETE, the dump said `complete: false`
/// (also when it replaced: after a reload, or on the first load); PARTIAL,
/// a pair of the dump was refused by the shape check (not by `parse=on`'s
/// OpenSSL parse, which refuses what the Lua refuses, per name).
pub const LOOKUP_FLAG_MERGED: u32 = 1;
pub const LOOKUP_FLAG_INCOMPLETE: u32 = 2;
pub const LOOKUP_FLAG_PARTIAL: u32 = 4;

/// The store's answer for one SNI, for LuaJIT's FFI (phase 3a, ROADMAP §4:
/// the Lua asks it next to its own store and logs a disagreement; it serves
/// nothing from it yet). Takes no lock: pins the current state word in this
/// process's reader slot (cfm_certs::readers; BUSY only without a slot or
/// under a publish storm), opens the current half (every range checked, as BlobView does;
/// a damaged blob answers BAD_BLOB, never a crash), looks the RAW SNI up as
/// set_cert does (normalised here, once: the caller must not normalise it,
/// normalisation is not idempotent on "a.."), and COPIES the version, the
/// matched name and the pair into `buf` before the pin is released: no
/// pointer into the zone ever leaves this call. Exported (`-Wl,-E`);
/// `smoke.sh` and `%check` check it.
///
/// # Safety
/// `sni` must point to `sni_len` readable bytes, `buf` to `cap` writable
/// bytes (either may be null with a zero length), and `out` to a
/// `CfmCertsAnswerV1`. To be called in a worker's own thread (the Lua's
/// handlers), never from another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_lookup_v1(
    sni: *const u8,
    sni_len: usize,
    buf: *mut u8,
    cap: usize,
    opts: c_int,
    out: *mut CfmCertsAnswerV1,
) -> c_int {
    if out.is_null() {
        return LOOKUP_BAD_ARGS;
    }
    // SAFETY: the caller's `out`; zeroed first, so no answer of an earlier
    // call is ever read as this one's
    let out = unsafe { &mut *out };
    *out = CfmCertsAnswerV1 {
        generation: 0,
        version_len: 0,
        name_len: 0,
        cert_len: 0,
        key_len: 0,
        kind: LOOKUP_KIND_NONE,
        flags: 0,
    };
    if (sni.is_null() && sni_len != 0)
        || (buf.is_null() && cap != 0)
        || opts & !(LOOKUP_OPT_KEY | LOOKUP_OPT_NO_PEM) != 0
        || opts == LOOKUP_OPT_KEY | LOOKUP_OPT_NO_PEM
    {
        return LOOKUP_BAD_ARGS;
    }
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return LOOKUP_NOT_CONFIGURED;
    }
    // SAFETY: the Worker lives for the worker's whole life; only read here
    let w = unsafe { &*w };
    let name: &[u8] = if sni_len == 0 {
        &[]
    } else {
        // SAFETY: the caller's `sni_len` bytes
        unsafe { core::slice::from_raw_parts(sni, sni_len) }
    };
    let Some(slot) = w.slot else {
        return LOOKUP_BUSY;
    };
    // SAFETY: the zone's header, mapped for this worker's life
    let h = unsafe { &*w.header };
    // no lock: the state word is pinned in this process's slot, and the
    // loader writes or zeroes no half a slot names (cfm_certs::readers)
    let Some(state) = h.readers.pin(slot, &h.state) else {
        // the store changed under every try: a publish storm
        return LOOKUP_BUSY;
    };
    // SAFETY: as above; the half the pinned word names is neither written
    // nor zeroed until `unpin`
    let rc = unsafe { lookup_pinned(w, h, state, name, buf, cap, opts, out) };
    h.readers.unpin(slot);
    rc
}

/// A lookup found a blob damaged that was good before: bad from here on, and
/// checked and loaded again at the next tick.
fn damaged(w: &Worker, generation: u64) {
    w.good_gen.set(0);
    w.bad_gen.set(generation);
    w.recheck.set(true);
}

/// The current blob, under the word pinned in this process's slot, or the
/// lookup's result code: LOOKUP_EMPTY, LOOKUP_BAD_BLOB.
///
/// # Safety
/// `state` is pinned (or names no half); the view lives until `unpin`.
unsafe fn open_pinned<'a>(w: &'a Worker, h: &Header, state: u64) -> Result<BlobView<'a>, c_int> {
    let active = rd::half(state);
    if active > 1 {
        return Err(LOOKUP_EMPTY);
    }
    let a = active as usize;
    // the half's length was stored before the state named it, and is not
    // changed while it is pinned
    let len = (h.len[a].load(Ordering::Acquire) as usize).min(w.max);
    // SAFETY: the current half of this process's own mapping: written
    // before the state named it, and neither written nor zeroed while this
    // process's slot names it
    let blob = unsafe { core::slice::from_raw_parts(w.buf[a] as *const u8, len) };
    // the generation, the flags and the half are one word: one publish. A
    // generation this process found good opens without the per-entry
    // loops; one it found bad answers BAD_BLOB; any other gets the full
    // check, which then decides (ROADMAP §4, 3b)
    let generation = rd::generation(state);
    if generation != 0 && generation == w.bad_gen.get() {
        return Err(LOOKUP_BAD_BLOB);
    }
    let opened = if generation != 0 && generation == w.good_gen.get() {
        let trusted = BlobView::open_trusted(blob);
        if trusted.is_err() {
            damaged(w, generation);
        }
        trusted
    } else {
        let full = BlobView::open(blob);
        if generation != 0 {
            if full.is_ok() {
                w.good_gen.set(generation);
            } else {
                w.bad_gen.set(generation);
            }
        }
        full
    };
    opened.map_err(|_| LOOKUP_BAD_BLOB)
}

/// `cfm_certs_lookup_v1` with `state` pinned in this process's slot.
///
/// # Safety
/// `state` is pinned (or names no half); `buf` holds `cap` writable bytes.
#[allow(clippy::too_many_arguments)]
unsafe fn lookup_pinned(
    w: &Worker,
    h: &Header,
    state: u64,
    sni: &[u8],
    buf: *mut u8,
    cap: usize,
    opts: c_int,
    out: &mut CfmCertsAnswerV1,
) -> c_int {
    let want_key = opts & LOOKUP_OPT_KEY != 0;
    let no_pem = opts & LOOKUP_OPT_NO_PEM != 0;
    // SAFETY: pinned, as above
    let v = match unsafe { open_pinned(w, h, state) } {
        Ok(v) => v,
        Err(rc) => return rc,
    };
    out.generation = rd::generation(state);
    out.flags = rd::flags(state);
    let ver = v.version();
    let hit = v
        .lookup_match(sni)
        .and_then(|(wild, n, i)| v.pair(i).map(|(c, k)| (wild, n, c, k)));
    let (matched, cert, key): (&[u8], &[u8], &[u8]) = match hit {
        Some((wild, n, c, k)) => {
            out.kind = if wild {
                LOOKUP_KIND_WILD
            } else {
                LOOKUP_KIND_EXACT
            };
            if no_pem {
                (n, &[][..], &[][..])
            } else {
                (n, c, if want_key { k } else { &[] })
            }
        }
        None => (&[], &[], &[]),
    };
    let fits = |x: &[u8]| u32::try_from(x.len()).ok();
    let (Some(vl), Some(nl), Some(cl), Some(kl)) =
        (fits(ver), fits(matched), fits(cert), fits(key))
    else {
        return LOOKUP_BAD_BLOB;
    };
    out.version_len = vl;
    out.name_len = nl;
    out.cert_len = cl;
    out.key_len = kl;
    let need = ver.len() + matched.len() + cert.len() + key.len();
    if need > cap {
        return LOOKUP_SHORT;
    }
    let mut at = 0usize;
    for part in [ver, matched, cert, key] {
        if !part.is_empty() {
            // SAFETY: `at + part.len() <= need <= cap` bytes of the caller's
            // buffer; the zone and the buffer never overlap
            unsafe { ptr::copy_nonoverlapping(part.as_ptr(), buf.add(at), part.len()) };
            at += part.len();
        }
    }
    if hit.is_some() {
        LOOKUP_HIT
    } else {
        LOOKUP_MISS
    }
}

/// Says that this binary reads `blob=` (phase 3c step 3, ROADMAP §4): CFM's
/// `cfm edge certs blob on`, its guard before every edge start and the
/// package's downgrade guard look for this exported name, as for
/// `cfm_certs_serve_v1`. Returns whether this worker's configuration says
/// `blob=on` (0 outside a worker or before init_process).
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_blob_v1() -> c_int {
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return 0;
    }
    // SAFETY: the Worker lives for the worker's whole life; only read here
    c_int::from(unsafe { (*w).blob_on })
}

/// Says that this binary reads `parse=` (ROADMAP §4, a phase 4
/// prerequisite: every pair parsed with OpenSSL at load): looked for by
/// CFM's guards and the package's downgrade guard, as `cfm_certs_blob_v1`.
/// Returns whether this worker's configuration says `parse=on` (0 outside a
/// worker or before init_process).
///
/// # Safety
/// To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_parse_v1() -> c_int {
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return 0;
    }
    // SAFETY: the Worker lives for the worker's whole life; only read here
    c_int::from(unsafe { (*w).parse_on })
}

/// Whether this worker's configuration says `serve=on` (3b, ROADMAP §4): 1
/// on; 0 off, without `cfm_certs_shadow`, outside a worker, or before
/// ngx_cfm's init_process in this worker (lua's init_worker runs first, so
/// the Lua asks on its first handshake). Read from the worker's own
/// configuration, which a reload replaces with new workers. Exported
/// (`-Wl,-E`); `smoke.sh` and `%check` check it.
///
/// # Safety
/// To be called in a worker's own thread (the Lua's handlers).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_certs_serve_v1() -> c_int {
    // SAFETY: this worker's own state, set once by init_worker in this thread
    let w = unsafe { ptr::addr_of!(WORKER).read() };
    if w.is_null() {
        return 0;
    }
    // SAFETY: the Worker lives for the worker's whole life; only read here
    c_int::from(unsafe { (*w).serve })
}
