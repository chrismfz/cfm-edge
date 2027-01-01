//! `cfm_fp on|off;`: the fingerprints of each TLS ClientHello (NATIVE-FP.md).
//!
//! On by default. nginx's own ClientHello callback, which runs on every TLS
//! listener, QUIC included, calls `hook` first (`patches/nginx/0008`). It
//! reads the raw hello (`patches/openssl/0001`) through `cfm_fp::compute` and
//! keeps the answer on the connection's `SSL` object, freed with it. Every
//! request of the connection reads it as `$cfm_ja4`, `$cfm_ja4n` and
//! `$cfm_qtp`.
//!
//! The first hello counts: after a HelloRetryRequest OpenSSL calls the
//! callback again, and the hook leaves what is there, also when the first had
//! no fingerprint.
//!
//! `$cfm_tls_tuple` is the tuple whose hash is CFM's `tls_fp` id: what was
//! negotiated and offered, from the same functions as nginx's `$ssl_*`, read
//! at a connection's first request that asks and kept next to the rest, plus
//! that request's HTTP version (`cfm_fp::tls`). A hello `compute` refuses has
//! one all the same.
//!
//! The variables say what the CONNECTION's client sent: behind a trusted
//! proxy, the proxy. "Not found" is "not reported": plain HTTP, off, or (the
//! first three) a hello `compute` refuses. Nothing decides from them here, and the hook has
//! no way to fail or hold up a handshake.

use core::ffi::{CStr, c_char, c_int, c_long, c_uint, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use cfm_fp::tls::Tls;
use cfm_fp::{Fingerprint, Hello};
use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_ERR, NGX_LOG_INFO, ngx_connection_t, ngx_http_request_t, ngx_http_variable_value_t,
    ngx_int_t, ngx_log_t, ngx_pnalloc, ngx_pool_t, ngx_str_t, ngx_uint_t,
};
use ngx::ngx_log_error;

type Hook = unsafe extern "C" fn(*mut ngx_connection_t, *mut c_void);
type End = unsafe extern "C" fn(*mut ngx_connection_t, *mut c_void, ngx_uint_t, ngx_uint_t);
/// One of nginx's `$ssl_*`, as its own variables read them.
type Get = unsafe extern "C" fn(*mut ngx_connection_t, *mut ngx_pool_t, *mut ngx_str_t) -> ngx_int_t;
type ExFree =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, c_int, c_long, *mut c_void);

unsafe extern "C" {
    /// `patches/nginx/0008`: null, or called at the start of nginx's
    /// ClientHello callback.
    static mut ngx_ssl_cfm_client_hello_hook: Option<Hook>;
    /// `patches/nginx/0010`: null, or called where the TLS of a client's connection ends, and again if that takes a while.
    static mut ngx_ssl_cfm_end_hook: Option<End>;

    fn ngx_ssl_get_ciphers(c: *mut ngx_connection_t, p: *mut ngx_pool_t, s: *mut ngx_str_t) -> ngx_int_t;
    fn ngx_ssl_get_curves(c: *mut ngx_connection_t, p: *mut ngx_pool_t, s: *mut ngx_str_t) -> ngx_int_t;
    fn ngx_ssl_get_alpn_protocol(c: *mut ngx_connection_t, p: *mut ngx_pool_t, s: *mut ngx_str_t) -> ngx_int_t;
    fn ngx_ssl_get_session_reused(c: *mut ngx_connection_t, p: *mut ngx_pool_t, s: *mut ngx_str_t) -> ngx_int_t;

    fn SSL_get_version(s: *const c_void) -> *const c_char;
    fn SSL_client_hello_isv2(s: *mut c_void) -> c_int;
    fn SSL_client_hello_get0_legacy_version(s: *mut c_void) -> c_uint;
    fn SSL_client_hello_get0_ciphers(s: *mut c_void, out: *mut *const u8) -> usize;
    fn cfm_SSL_client_hello_get0_extensions_raw(s: *mut c_void, out: *mut *const u8) -> usize;
    fn SSL_get_ex_data(s: *const c_void, idx: c_int) -> *mut c_void;
    fn SSL_set_ex_data(s: *mut c_void, idx: c_int, data: *mut c_void) -> c_int;
    fn CRYPTO_get_ex_new_index(
        class: c_int,
        argl: c_long,
        argp: *mut c_void,
        new: *mut c_void,
        dup: *mut c_void,
        free: Option<ExFree>,
    ) -> c_int;
}

/// openssl/crypto.h `CRYPTO_EX_INDEX_SSL` (`SSL_get_ex_new_index` is a macro).
const CRYPTO_EX_INDEX_SSL: c_int = 0;

/// This process' ex_data index: `OFF` where the configuration says so,
/// `FAILED` when OpenSSL gave none.
static INDEX: AtomicI32 = AtomicI32::new(OFF);
const OFF: i32 = -1;
const FAILED: i32 = -2;

/// What hangs on the `SSL`.
struct Kept {
    /// `None` for a hello without a fingerprint, so that a second hello does
    /// not take its place
    hello: Option<Fingerprint>,
    /// `None` until a request asks
    tls: Option<Tls>,
    /// stats.rs has counted how it ended
    ended: bool,
}

/// Before this process takes a connection.
///
/// # Safety
/// From `init_process`, `log` live.
/// `ends`: whether the configuration has `cfm_stats`.
pub unsafe fn init(on: bool, ends: bool, log: *mut ngx_log_t) {
    // SAFETY: the process' only thread; an index lives as long as the process
    unsafe {
        let mut index = INDEX.load(Ordering::Relaxed);
        if on && index < 0 {
            index = CRYPTO_get_ex_new_index(
                CRYPTO_EX_INDEX_SSL,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                Some(free),
            );
            // 0 is OpenSSL's own (app data)
            if index <= 0 {
                index = FAILED;
            }
        } else if !on {
            index = OFF;
        }
        INDEX.store(index, Ordering::Relaxed);
        ngx_ssl_cfm_client_hello_hook = if index > 0 { Some(hook) } else { None };
        ngx_ssl_cfm_end_hook = if index > 0 && ends { Some(ended) } else { None };
        crate::stats::counted(index > 0 && ends);
        match index {
            OFF => {
                ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_fp off: no fingerprints");
            }
            FAILED => {
                ngx_log_error!(
                    NGX_LOG_ERR,
                    log,
                    "ngx_cfm: cfm_fp: OpenSSL gave no ex_data index: no fingerprints"
                );
            }
            _ => {
                ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_fp on: reads each ClientHello");
            }
        }
    }
}

/// Whether this process reads each ClientHello.
pub fn on() -> bool {
    INDEX.load(Ordering::Relaxed) > 0
}

/// `{"state":"on","tuple":true}` (there is a `$cfm_tls_tuple`), or `"off"` or
/// `"failed"` alone, for `cfm_native_status_v1`.
pub fn status(o: &mut String) {
    o.push_str(match INDEX.load(Ordering::Relaxed) {
        OFF => r#"{"state":"off"}"#,
        FAILED => r#"{"state":"failed"}"#,
        _ => r#"{"state":"on","tuple":true}"#,
    });
}

/// OpenSSL frees the `SSL`: ours goes with it.
unsafe extern "C" fn free(
    _parent: *mut c_void,
    data: *mut c_void,
    _ad: *mut c_void,
    _idx: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: the Box `hook` leaked, freed once
        drop(unsafe { Box::from_raw(data as *mut Kept) });
    }
}

/// The TLS of a client's connection ends: `ok`, with its handshake done.
unsafe extern "C" fn ended(c: *mut ngx_connection_t, ssl: *mut c_void, ok: ngx_uint_t, requests: ngx_uint_t) {
    // SAFETY: nginx's live connection and its SSL, and what `hook` hung on that
    unsafe {
        let kept = (SSL_get_ex_data(ssl, INDEX.load(Ordering::Relaxed)) as *mut Kept).as_mut();
        // (without a hello there is no shutdown that waits, so this is the only call)
        if kept.is_some_and(|k| core::mem::replace(&mut k.ended, true)) {
            return;
        }
        crate::stats::tls_ended(c, ok != 0, requests);
    }
}

unsafe extern "C" fn hook(c: *mut ngx_connection_t, ssl: *mut c_void) {
    let index = INDEX.load(Ordering::Relaxed);
    // SAFETY: nginx's ClientHello callback, with its live connection and SSL
    unsafe {
        if index <= 0 || !SSL_get_ex_data(ssl, index).is_null() {
            return;
        }
        let kept = Box::into_raw(Box::new(Kept { hello: read(c, ssl), tls: None, ended: false }));
        if SSL_set_ex_data(ssl, index, kept as *mut c_void) != 1 {
            drop(Box::from_raw(kept));
        }
    }
}

/// # Safety
/// Inside the ClientHello callback of `ssl`, whose connection is `c`.
unsafe fn read(c: *mut ngx_connection_t, ssl: *mut c_void) -> Option<Fingerprint> {
    // SAFETY: OpenSSL's pointers into the hello are good until the callback
    // returns, and `compute` keeps none
    unsafe {
        let part = |get: unsafe extern "C" fn(*mut c_void, *mut *const u8) -> usize| {
            let mut p = ptr::null();
            let n = get(ssl, &mut p);
            // a hello without extensions: a null pointer
            if p.is_null() || n == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(p, n)
            }
        };
        let sslv2 = SSL_client_hello_isv2(ssl) != 0;
        let hello = Hello {
            ciphers: part(SSL_client_hello_get0_ciphers),
            extensions: part(cfm_SSL_client_hello_get0_extensions_raw),
            legacy_version: SSL_client_hello_get0_legacy_version(ssl) as u16,
            sslv2,
            quic: !(*c).listening.is_null() && (*(*c).listening).quic() != 0,
        };
        cfm_fp::compute(&hello, &|b| Some(cfm_waf::sha256::digest(b)))
    }
}

/// The handshake's part of the tuple. `Err`: no memory.
///
/// # Safety
/// `r` is live, and its connection has an `SSL`.
unsafe fn handshake(r: *mut ngx_http_request_t) -> Result<Option<Tls>, ()> {
    // SAFETY: nginx's own getters, called as its variables call them: each
    // gives bytes of the request's pool or of the connection, good until the
    // copy `Tls::new` makes
    unsafe {
        let c = (*r).connection;
        let get = |f: Get| {
            let mut s = ngx_str_t { len: 0, data: ptr::null_mut() };
            if f(c, (*r).pool, &mut s) != Status::NGX_OK.into() {
                return Err(());
            }
            Ok(bytes(s))
        };
        let version = SSL_get_version((*(*c).ssl).connection as *const c_void);
        let version = if version.is_null() { &[][..] } else { CStr::from_ptr(version).to_bytes() };
        Ok(Tls::new(
            version,
            get(ngx_ssl_get_ciphers)?,
            get(ngx_ssl_get_curves)?,
            get(ngx_ssl_get_alpn_protocol)?,
            get(ngx_ssl_get_session_reused)?,
        ))
    }
}

/// # Safety
/// `s` holds its length of live bytes for as long as the answer is used.
unsafe fn bytes<'a>(s: ngx_str_t) -> &'a [u8] {
    if s.len == 0 || s.data.is_null() {
        return &[];
    }
    // SAFETY: as above
    unsafe { core::slice::from_raw_parts(s.data, s.len) }
}

/// `$cfm_ja4` (`data` 0), `$cfm_ja4n` (1), `$cfm_qtp` (2) and
/// `$cfm_tls_tuple` (3).
///
/// # Safety
/// nginx asks for a variable of a live request.
pub unsafe extern "C" fn variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    data: usize,
) -> ngx_int_t {
    // SAFETY: as above. The connection's `ssl` is null on plain HTTP; an
    // HTTP/2 or HTTP/3 stream's is its connection's
    unsafe {
        let v = &mut *v;
        v.set_not_found(1);
        let index = INDEX.load(Ordering::Relaxed);
        let ssl = (*(*r).connection).ssl;
        if index <= 0 || ssl.is_null() || (*ssl).connection.is_null() {
            return Status::NGX_OK.into();
        }
        let kept = SSL_get_ex_data((*ssl).connection as *const c_void, index) as *mut Kept;
        // the hook ran for every connection it could keep something for
        let Some(kept) = kept.as_mut() else {
            return Status::NGX_OK.into();
        };
        let tuple;
        let text: &[u8] = if data == 3 {
            if kept.tls.is_none() {
                match handshake(r) {
                    Ok(tls) => kept.tls = tls,
                    Err(()) => return Status::NGX_ERROR.into(),
                }
            }
            match kept.tls.as_ref().and_then(|t| t.tuple(bytes((*r).http_protocol))) {
                Some(t) => tuple = t,
                None => return Status::NGX_OK.into(),
            }
            &tuple
        } else {
            match (data, &kept.hello) {
                (0, Some(f)) => &f.ja4,
                (1, Some(f)) => &f.ja4n,
                (_, Some(Fingerprint { qtp: Some(q), .. })) => q,
                _ => return Status::NGX_OK.into(),
            }
        };
        // a copy: the value is the request's
        let p = ngx_pnalloc((*r).pool, text.len()) as *mut u8;
        if p.is_null() {
            return Status::NGX_ERROR.into();
        }
        ptr::copy_nonoverlapping(text.as_ptr(), p, text.len());
        v.set_valid(1);
        v.set_no_cacheable(1);
        v.set_not_found(0);
        v.set_len(text.len() as u32);
        v.data = p;
    }
    Status::NGX_OK.into()
}
