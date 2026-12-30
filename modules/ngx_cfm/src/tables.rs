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
//! int cfm_tables_addr_v1(const unsigned char *ip, size_t ip_len);
//! int cfm_tables_client_v1(const unsigned char *ip, size_t ip_len, int count, unsigned char out[48]);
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
//!
//! `addr`: bits. 1 CFM leaves this client alone (the node's own address, loopback, `IGNORE_IPS`,
//! `IGNORE_NETS`); 2 that list is not reported (loopback still says 1); 4 a trusted proxy's own address;
//! 8 that list is not reported, so 4 says nothing. Something that is no address has 0 of 1 and 4.
//! `client`: how many bytes of `out` say what the address is counted as (`count` 1) or banned as (0): an IPv6
//! client's /64; a count keeps the address where its /64 holds one that is left alone. 0: it counts as it is written.
//! Less than 0, for a count: the list of those left alone is not reported.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use cfm_tables::{Answer, Mode, Tables, address, always_alone, client, keys, never_alone};
use ngx::ffi::{ngx_command_t, ngx_conf_t, ngx_cycle_t};

use crate::certs::MainConf;
use crate::shared::sha256;
use crate::watch::{self, Conf, Held, Watch};

/// `cfm_tables <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above
    unsafe { watch::directive(cf, &mut (*(conf as *mut MainConf)).tables) }
}

impl Held for Tables {
    const NAME: &'static str = "cfm_tables";

    fn open(file: Vec<u8>) -> Result<Self, String> {
        Tables::open(file, sha256)
    }

    fn seq(&self) -> u64 {
        self.seq()
    }

    fn written(&self) -> i64 {
        self.written()
    }

    fn counts(&self, o: &mut String) {
        let names = ["bans", "denies", "policies", "lockdowns", "revoked", "ua", "alone", "proxies"];
        for (name, n) in names.iter().zip(self.counts()) {
            match n {
                Some(n) => _ = write!(o, r#","{name}":{n}"#),
                None => _ = write!(o, r#","{name}":null"#),
            }
        }
    }
}

static mut WORKER: *mut Watch<Tables> = ptr::null_mut();
/// The directive is there (a worker's, for the status).
static ON: AtomicBool = AtomicBool::new(false);

/// # Safety
/// A new worker with its live cycle.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    // SAFETY: as above
    unsafe { WORKER = Watch::start(cycle, c) };
    ON.store(true, Ordering::Relaxed);
}

/// The part of the module's status: of the worker that is asked.
pub fn status(o: &mut String) {
    match worker() {
        Some(w) => w.status(o),
        None if ON.load(Ordering::Relaxed) => o.push_str(r#"{"state":"failed"}"#),
        None => o.push_str(r#"{"state":"off"}"#),
    }
}

fn worker() -> Option<&'static Watch<Tables>> {
    // SAFETY: set once, in this process's only thread, and never freed. Its tick changes it, and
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
pub fn tables() -> Option<&'static Tables> {
    worker()?.held()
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

/// See the module's text.
///
/// # Safety
/// `ip` is null or readable for `ip_len` bytes. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_addr_v1(ip: *const u8, ip_len: usize) -> c_int {
    // SAFETY: the caller's string, used only in this call
    let ip = address(unsafe { bytes(ip, ip_len) });
    let t = tables();
    // (an address only to know whether the list is there)
    let any = ip.unwrap_or(core::net::Ipv4Addr::UNSPECIFIED.into());
    let (alone, proxy) = (t.and_then(|t| t.alone(any)), t.and_then(|t| t.proxy(any)));
    let yes = |v: Option<bool>| ip.is_some() && v == Some(true);
    let alone_yes = ip.is_some_and(always_alone) || yes(alone) && !ip.is_some_and(never_alone);
    c_int::from(alone_yes) | c_int::from(alone.is_none()) << 1 | c_int::from(yes(proxy)) << 2 | c_int::from(proxy.is_none()) << 3
}

/// See the module's text.
///
/// # Safety
/// `ip` is null or readable for `ip_len` bytes, `out` null or writable for 48. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_tables_client_v1(ip: *const u8, ip_len: usize, count: c_int, out: *mut u8) -> c_int {
    // SAFETY: the caller's string, used only in this call
    let Some(ip) = address(unsafe { bytes(ip, ip_len) }) else { return 0 };
    let t = tables().filter(|_| count != 0);
    if count != 0 && t.is_none_or(|t| t.alone(ip).is_none()) {
        return -1;
    }
    let Some(key) = client(ip, t) else { return 0 };
    if out.is_null() || key.len() > 48 {
        return 0;
    }
    // SAFETY: 48 bytes of the caller's
    unsafe { ptr::copy_nonoverlapping(key.as_ptr(), out, key.len()) };
    key.len() as c_int
}
