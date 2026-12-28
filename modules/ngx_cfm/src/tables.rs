//! `cfm_tables`: CFM's edge bans, client denies, vhost lockdowns, clearances taken back,
//! fingerprint policies and user-agent rules, answered from one file the cfm daemon writes
//! (NATIVE-TABLES.md, steps T1 to T3).
//!
//! With `cfm_tables <path>;` in the http block, each worker looks at the file
//! (`/var/lib/cfm/edge-tables.bin`) every `interval`, and when it is another one reads it into
//! its own memory, checks all of it (`cfm_tables::Tables::open`) and answers from it from then
//! on. A file that is not there or fails the check leaves what the worker has.
//!
//! **A copy per worker, no shared memory** (unlike `cfm_geo_table`): the file is some tens of
//! kilobytes, against the geo table's 12 MB, so there is nothing to share, and with that no
//! zone, no lock and no reader slot. The daemon writes it every minute at least, so a worker
//! reads it as often: well under a millisecond. A new worker reads it before it takes a
//! connection.
//!
//! **Nothing here decides.** CFM's Lua asks, and the edge refuses nobody by itself. Without the
//! directive there is no timer, and every answer is "not reported".
//!
//! ```c
//! int cfm_tables_ban_v1(const unsigned char *ip, size_t ip_len, int64_t now);
//! int cfm_tables_revoked_v1(const unsigned char *ip, size_t ip_len, int64_t now);
//! int cfm_tables_lockdown_v1(const unsigned char *host, size_t host_len, int64_t now);
//! int cfm_tables_deny_v1(const unsigned char *ip, size_t ip_len,
//!                        const unsigned char *country, size_t country_len, int64_t asn, int64_t now);
//! int cfm_tables_fp_v1(const unsigned char *tuple, size_t tuple_len, int64_t now, unsigned char id[8]);
//! int cfm_tables_ua_v1(const unsigned char *ua, size_t ua_len, int64_t now,
//!                      unsigned char *out, size_t cap, size_t *out_len);
//! ```
//!
//! The first four: -1 not reported (no directive, no file yet, no such list, one
//! that is off, a deny or a policy the daemon has not confirmed for 10 minutes);
//! 0 no; 1 yes, only to be logged; 2 yes, enforced; 4 it cannot tell (`deny`: a country or an ASN
//! it needs was not given). `ban` adds 8 to a yes that is by the client's IPv6 /64. An address
//! that is none ("unix:") is a no. `country`: two letters, else unknown; `asn`: -1 unknown, 0 no
//! record. `host`: lower case, without port and last dot. `now`: Unix time.
//!
//! `fp`: the policy armed for a `$cfm_tls_tuple`: -1 not reported, 0 none, 1 challenge,
//! 2 challenge_v2, 3 deny; `id` is the fingerprint's 8 hex digits, for a log, or 8 zero bytes
//! for a tuple that is none (0 then). `ua`: the emergency rule of a user agent: -1 not reported,
//! 0 none, 1 throttle, 2 block; with a rule, `out` holds the form the rule names (`out_len`
//! bytes; none if `cap` is too small).

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use cfm_tables::{Answer, Mode, Tables, address, keys};
use ngx::ffi::{
    NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_command_t, ngx_conf_t, ngx_cycle_t,
    ngx_event_t, ngx_int_t, ngx_log_t, ngx_msec_t, ngx_parse_size, ngx_parse_time, ngx_str_t,
    ngx_worker,
};
use ngx::ngx_log_error;

use crate::certs::MainConf;
use crate::shared::{ID_LEN, ReadErr, file_id, mono_secs, open_dir, read_at, safe, sha256, str_of};

/// Default and bounds of `max=`: 200,000 bans, CFM's most, are 1.6 MB (4.8 if all are IPv6).
const MAX_DEFAULT: usize = 8 << 20;
const MAX_MIN: usize = 64 << 10;
const MAX_MAX: usize = 64 << 20;
/// Default and lower bound of `interval=`, in ms.
const INTERVAL_DEFAULT: ngx_msec_t = 1_000;
const INTERVAL_MIN: ngx_msec_t = 100;
/// The same trouble is said again this often.
const SAY_AGAIN_SECS: u64 = 3600;

/// The directive's part of the module's main conf.
#[repr(C)]
pub struct Conf {
    path: ngx_str_t,
    /// `spare=`; null: none
    spare: ngx_str_t,
    max: usize,
    interval: ngx_msec_t,
    owner: u32,
}

impl Default for Conf {
    fn default() -> Self {
        let none = || ngx_str_t { len: 0, data: ptr::null_mut() };
        Conf { path: none(), spare: none(), max: 0, interval: 0, owner: 0 }
    }
}

const _: () = assert!(core::mem::align_of::<Conf>() <= 8);

/// `cfm_tables <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    fn no(why: &'static core::ffi::CStr) -> *mut c_char {
        why.as_ptr() as *mut c_char
    }
    // SAFETY: as above
    unsafe {
        let c = &mut (*(conf as *mut MainConf)).tables;
        if !c.path.data.is_null() {
            return no(c"is duplicate");
        }
        let args = (*cf).args;
        let v = (*args).elts as *mut ngx_str_t;
        let path = *v.add(1);
        if str_of(&path).first() != Some(&b'/') {
            return no(c"needs an absolute path");
        }
        let (mut max, mut interval, mut owner) = (MAX_DEFAULT, INTERVAL_DEFAULT, 0);
        let mut spare = Conf::default().spare;
        for i in 2..(*args).nelts {
            let a = *v.add(i);
            let s = str_of(&a);
            let text = |rest: &[u8]| ngx_str_t { len: rest.len(), data: rest.as_ptr() as *mut u8 };
            if let Some(rest) = s.strip_prefix(b"max=") {
                let n = ngx_parse_size(&mut text(rest));
                if n < MAX_MIN as isize || n > MAX_MAX as isize {
                    return no(c"has an invalid max= (64k to 64m)");
                }
                max = n as usize;
            } else if let Some(rest) = s.strip_prefix(b"interval=") {
                let ms = ngx_parse_time(&mut text(rest), 0);
                if ms < INTERVAL_MIN as ngx_int_t {
                    return no(c"has an invalid interval= (100ms or more)");
                }
                interval = ms as ngx_msec_t;
            } else if let Some(rest) = s.strip_prefix(b"spare=") {
                if rest.first() != Some(&b'/') || rest == str_of(&path) {
                    return no(c"has an invalid spare= (another absolute path)");
                }
                spare = text(rest);
            } else if let Some(rest) = s.strip_prefix(b"owner=") {
                match core::str::from_utf8(rest).ok().and_then(|x| x.parse().ok()) {
                    Some(u) => owner = u,
                    None => return no(c"has an invalid owner= (a numeric uid)"),
                }
            } else {
                return no(c"has an unknown parameter (spare=, max=, interval=, owner=)");
            }
        }
        *c = Conf { path, spare, max, interval, owner };
        ptr::null_mut()
    }
}

/// A worker's own copy. A worker is one thread.
struct Worker {
    ev: ngx_event_t,
    interval: ngx_msec_t,
    owner: u32,
    max: usize,
    /// the daemon's file, then `spare=`
    files: Vec<Source>,
    tables: Option<Tables>,
    /// which of them it is from
    from: usize,
    loaded_at: i64,
}

struct Source {
    path: PathBuf,
    shown: String,
    /// not being there is no trouble
    spare: bool,
    /// the last file dealt with, whether it was taken or refused
    tried: [u64; ID_LEN],
    /// the trouble that stands, and when it was last said
    trouble: String,
    said_at: u64,
}

impl Source {
    fn new(path: &ngx_str_t, spare: bool) -> Self {
        let raw = str_of(path);
        Source {
            path: PathBuf::from(OsStr::from_bytes(raw)),
            shown: safe(raw),
            spare,
            tried: [0; ID_LEN],
            trouble: String::new(),
            said_at: 0,
        }
    }

    /// The file's lists, if it is another one than last time and a good one.
    fn look(&mut self, log: *mut ngx_log_t, owner: u32, max: usize) -> Option<Tables> {
        // lstat: a link is another file, and is refused at the open
        let id = match std::fs::symlink_metadata(&self.path) {
            Ok(m) => file_id(&m),
            Err(e) => {
                self.tried = [0; ID_LEN]; // whatever comes back is read
                // (the daemon's start makes /run/cfm, and lets the workers in a moment later)
                use std::io::ErrorKind::{NotFound, PermissionDenied};
                if self.spare && matches!(e.kind(), NotFound | PermissionDenied) {
                    self.trouble.clear();
                } else {
                    self.say(log, &e.to_string());
                }
                return None;
            }
        };
        if id == self.tried {
            if !self.trouble.is_empty() {
                let still = self.trouble.clone();
                self.say(log, &still);
            }
            return None;
        }
        let read = open_dir(&self.path, owner)
            .and_then(|(d, name)| read_at(owner, &d, &name, Some(id), max as u64));
        match read.map(|b| Tables::open(b, sha256)) {
            Ok(Ok(t)) => {
                self.tried = id;
                self.trouble.clear();
                return Some(t);
            }
            Ok(Err(why)) => {
                self.tried = id;
                self.say(log, &why);
            }
            Err(ReadErr::Refused(id, why)) => {
                self.tried = id;
                self.say(log, &why);
            }
            Err(ReadErr::Io(why)) => self.say(log, &why),
            // replaced meanwhile: read at the next tick
            Err(ReadErr::Moved | ReadErr::Absent) => (),
        }
        None
    }

    /// Trouble with the file: when it is new, then hourly. Every worker meets it; the first
    /// one says it where a node logs, the others at info.
    fn say(&mut self, log: *mut ngx_log_t, why: &str) {
        let now = mono_secs();
        if self.trouble == why && now.saturating_sub(self.said_at) < SAY_AGAIN_SECS {
            return;
        }
        if self.trouble != why {
            self.trouble = why.to_owned();
        }
        self.said_at = now;
        // SAFETY: nginx's number of this worker, set before init_process
        let level = if unsafe { ngx_worker } == 0 { NGX_LOG_WARN } else { NGX_LOG_INFO };
        ngx_log_error!(level, log, "ngx_cfm: cfm_tables: {} not loaded: {} (kept what is loaded)", self.shown, why);
    }
}

static mut WORKER: *mut Worker = ptr::null_mut();
/// The directive is there (a worker's, for the status).
static ON: AtomicBool = AtomicBool::new(false);

pub fn configured(mcf: Option<&MainConf>) -> bool {
    mcf.is_some_and(|m| !m.tables.path.data.is_null())
}

fn unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// From init_process, in a worker: reads the file before the first connection, and watches it.
///
/// # Safety
/// A new worker with its live cycle.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    // SAFETY: as above; the Worker lives as long as the process
    unsafe {
        let log = (*cycle).log;
        let mut files = vec![Source::new(&c.path, false)];
        if !c.spare.data.is_null() {
            files.push(Source::new(&c.spare, true));
        }
        ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_tables: watching {} every {}ms", files[0].shown, c.interval);
        let w = Box::into_raw(Box::new(Worker {
            ev: core::mem::zeroed(),
            interval: c.interval,
            owner: c.owner,
            max: c.max,
            files,
            tables: None,
            from: 0,
            loaded_at: 0,
        }));
        (*w).ev.handler = Some(tick);
        (*w).ev.data = w as *mut c_void;
        (*w).ev.log = log;
        // a pending tick never keeps a worker that is shutting down alive
        (*w).ev.set_cancelable(1);
        (*w).look(log);
        WORKER = w;
        ON.store(true, Ordering::Relaxed);
        // the workers one after the other, not all in one millisecond
        ngx_add_timer(ptr::addr_of_mut!((*w).ev), (*w).interval + (ngx_worker as ngx_msec_t % 64));
    }
}

/// A worker that drains goes on: its requests are asked about too.
unsafe extern "C" fn tick(ev: *mut ngx_event_t) {
    // SAFETY: our event, its data our Worker, in the worker's own thread; no lookup is on the way
    unsafe {
        let w = &mut *((*ev).data as *mut Worker);
        w.look((*ev).log);
        ngx_add_timer(ev, w.interval);
    }
}

impl Worker {
    /// Reads each file that is another one than before. The spare counts only while it is the
    /// newer: the daemon writes there what it cannot write to the first (a full disk).
    fn look(&mut self, log: *mut ngx_log_t) {
        for i in 0..self.files.len() {
            let f = &mut self.files[i];
            let Some(t) = f.look(log, self.owner, self.max) else { continue };
            // (its own file always goes on, even if the clock went back)
            // At a tie the first file: the daemon goes back to it.
            if i != self.from && self.tables.as_ref().is_some_and(|had| t.written() < had.written() + i as i64) {
                continue;
            }
            if self.tables.is_none() || i != self.from {
                ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_tables: loaded, content {} of {}", t.seq(), f.shown);
            }
            self.from = i;
            self.loaded_at = unix_secs();
            self.tables = Some(t);
        }
    }

    fn status(&self, o: &mut String) {
        o.push_str(r#"{"state":"on","path":"#);
        crate::status::text(o, &self.files[0].shown);
        o.push_str(r#","loaded":"#);
        match &self.tables {
            None => o.push_str("null"),
            Some(t) => {
                let _ = write!(o, r#"{{"seq":{},"written":{},"at":{},"spare":{}"#, t.seq(), t.written(), self.loaded_at, self.from > 0);
                let names = ["bans", "denies", "policies", "lockdowns", "revoked", "ua"];
                for (name, n) in names.iter().zip(t.counts()) {
                    match n {
                        Some(n) => _ = write!(o, r#","{name}":{n}"#),
                        None => _ = write!(o, r#","{name}":null"#),
                    }
                }
                o.push('}');
            }
        }
        o.push_str(r#","trouble":"#);
        match self.files.iter().find(|f| !f.trouble.is_empty()) {
            None => o.push_str("null"),
            Some(f) => crate::status::text(o, &f.trouble),
        }
        o.push('}');
    }
}

/// The part of the module's status: of the worker that is asked.
pub fn status(o: &mut String) {
    match worker() {
        Some(w) => w.status(o),
        None if ON.load(Ordering::Relaxed) => o.push_str(r#"{"state":"failed"}"#),
        None => o.push_str(r#"{"state":"off"}"#),
    }
}

fn worker() -> Option<&'static Worker> {
    // SAFETY: set once, in this process's only thread, and never freed. `tick` changes it, and
    // no reference from here lives across a tick: each caller is done before it returns
    unsafe { ptr::addr_of!(WORKER).read().as_ref() }
}

/// # Safety
/// `p` is null or readable for `n` bytes, for as long as the result is used.
unsafe fn bytes<'a>(p: *const u8, n: usize) -> &'a [u8] {
    if p.is_null() || n > isize::MAX as usize {
        return &[];
    }
    // SAFETY: as above
    unsafe { core::slice::from_raw_parts(p, n) }
}

fn code(a: Answer) -> c_int {
    match a {
        Answer::NotReported => -1,
        Answer::No => 0,
        Answer::Unsure => 4,
        Answer::Yes { mode, wide } => (if mode == Mode::Enforce { 2 } else { 1 }) + if wide { 8 } else { 0 },
    }
}

/// The lists. Each entry has its own end; a deny or a policy also counts only while the daemon
/// confirms it (the crate's `BELIEVED`), so a daemon that stopped leaves the bans and takes no
/// arm further than ten minutes.
fn tables() -> Option<&'static Tables> {
    worker()?.tables.as_ref()
}

/// See the module's text.
///
/// # Safety
/// `ip` is null or readable for `ip_len` bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_ban_v1(ip: *const u8, ip_len: usize, now: i64) -> c_int {
    // SAFETY: the caller's string, used only in this call
    let ip = address(unsafe { bytes(ip, ip_len) });
    tables().map_or(-1, |t| ip.map_or(0, |ip| code(t.banned(ip, now))))
}

/// See the module's text.
///
/// # Safety
/// `ip` is null or readable for `ip_len` bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_revoked_v1(ip: *const u8, ip_len: usize, now: i64) -> c_int {
    // SAFETY: the caller's string, used only in this call
    let ip = address(unsafe { bytes(ip, ip_len) });
    tables().map_or(-1, |t| ip.map_or(0, |ip| code(t.revoked(ip, now))))
}

/// See the module's text.
///
/// # Safety
/// `host` is null or readable for `host_len` bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_lockdown_v1(host: *const u8, host_len: usize, now: i64) -> c_int {
    // SAFETY: the caller's string, used only in this call
    let host = unsafe { bytes(host, host_len) };
    tables().map_or(-1, |t| code(t.locked_down(host, now)))
}

/// See the module's text.
///
/// # Safety
/// Each pointer is null or readable for its length. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_deny_v1(
    ip: *const u8,
    ip_len: usize,
    country: *const u8,
    country_len: usize,
    asn: i64,
    now: i64,
) -> c_int {
    // SAFETY: the caller's strings, used only in this call
    let (ip, cc) = unsafe { (address(bytes(ip, ip_len)), bytes(country, country_len)) };
    let cc = <[u8; 2]>::try_from(cc).ok().filter(|c| c.iter().all(u8::is_ascii_alphabetic));
    tables().map_or(-1, |t| ip.map_or(0, |ip| code(t.denied(ip, cc, u32::try_from(asn).ok(), now))))
}

/// See the module's text.
///
/// # Safety
/// `tuple` is null or readable for its length; `id` is null or writable for 8 bytes. In the
/// worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_fp_v1(tuple: *const u8, tuple_len: usize, now: i64, id: *mut u8) -> c_int {
    // SAFETY: the caller's string, used only in this call
    let n = keys::fingerprint(unsafe { bytes(tuple, tuple_len) }, sha256);
    if !id.is_null() {
        let mut hex = [0u8; 8];
        if let Some(n) = n {
            for (i, h) in hex.iter_mut().enumerate() {
                *h = b"0123456789abcdef"[(n >> (28 - 4 * i) & 15) as usize];
            }
        }
        // SAFETY: 8 bytes of the caller's
        unsafe { ptr::copy_nonoverlapping(hex.as_ptr(), id, 8) };
    }
    let Some(t) = tables() else { return -1 };
    match n {
        Some(n) => t.policy(n, now).map_or(-1, |p| p.map_or(0, |p| p as c_int)),
        None => 0,
    }
}

/// See the module's text.
///
/// # Safety
/// `ua` is null or readable for its length, `out` null or writable for `cap` bytes, `out_len`
/// null or writable. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_ua_v1(
    ua: *const u8,
    ua_len: usize,
    now: i64,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> c_int {
    let put = |n: usize| {
        if !out_len.is_null() {
            // SAFETY: the caller's
            unsafe { *out_len = n };
        }
    };
    put(0);
    let Some(t) = tables() else { return -1 };
    match t.any_ua() {
        None => return -1,
        Some(false) => return 0, // the usual case: the user agent is not looked at
        Some(true) => (),
    }
    // SAFETY: the caller's string, used only in this call
    let ua = keys::user_agent(unsafe { bytes(ua, ua_len) });
    let Some(Some(action)) = t.ua_rule(&ua, now) else { return 0 };
    if !out.is_null() && ua.len() <= cap {
        // SAFETY: room for it, in the caller's buffer
        unsafe { ptr::copy_nonoverlapping(ua.as_ptr(), out, ua.len()) };
        put(ua.len());
    }
    action as c_int
}
