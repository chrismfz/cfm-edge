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
//! The variables say what the CONNECTION's client sent: behind a trusted
//! proxy, the proxy. "Not found" is "not reported": plain HTTP, off, or a
//! hello `compute` refuses. Nothing decides from them here, and the hook has
//! no way to fail or hold up a handshake.

use core::ffi::{c_int, c_long, c_uint, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use cfm_fp::{Fingerprint, Hello};
use ngx::core::Status;
use ngx::ffi::{
    NGX_LOG_ERR, NGX_LOG_INFO, ngx_connection_t, ngx_http_request_t, ngx_http_variable_value_t,
    ngx_int_t, ngx_log_t, ngx_pnalloc,
};
use ngx::ngx_log_error;

type Hook = unsafe extern "C" fn(*mut ngx_connection_t, *mut c_void);
type ExFree =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, c_int, c_long, *mut c_void);

unsafe extern "C" {
    /// `patches/nginx/0008`: null, or called at the start of nginx's
    /// ClientHello callback.
    static mut ngx_ssl_cfm_client_hello_hook: Option<Hook>;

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

/// What hangs on the `SSL`: `None` for a hello without a fingerprint, so that
/// a second hello does not take its place.
type Kept = Option<Fingerprint>;

/// Before this process takes a connection.
///
/// # Safety
/// From `init_process`, `log` live.
pub unsafe fn init(on: bool, log: *mut ngx_log_t) {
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

/// `{"state":"on"|"off"|"failed"}`, for `cfm_native_status_v1`.
pub fn status(o: &mut String) {
    o.push_str(match INDEX.load(Ordering::Relaxed) {
        OFF => r#"{"state":"off"}"#,
        FAILED => r#"{"state":"failed"}"#,
        _ => r#"{"state":"on"}"#,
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

unsafe extern "C" fn hook(c: *mut ngx_connection_t, ssl: *mut c_void) {
    let index = INDEX.load(Ordering::Relaxed);
    // SAFETY: nginx's ClientHello callback, with its live connection and SSL
    unsafe {
        if index <= 0 || !SSL_get_ex_data(ssl, index).is_null() {
            return;
        }
        let kept = Box::into_raw(Box::new(read(c, ssl)));
        if SSL_set_ex_data(ssl, index, kept as *mut c_void) != 1 {
            drop(Box::from_raw(kept));
        }
    }
}

/// # Safety
/// Inside the ClientHello callback of `ssl`, whose connection is `c`.
unsafe fn read(c: *mut ngx_connection_t, ssl: *mut c_void) -> Kept {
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

/// `$cfm_ja4` (`data` 0), `$cfm_ja4n` (1) and `$cfm_qtp` (2).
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
        let kept = SSL_get_ex_data((*ssl).connection as *const c_void, index) as *const Kept;
        let Some(Some(f)) = kept.as_ref() else {
            return Status::NGX_OK.into();
        };
        let text: &[u8] = match (data, &f.qtp) {
            (0, _) => &f.ja4,
            (1, _) => &f.ja4n,
            (_, Some(q)) => q,
            _ => return Status::NGX_OK.into(),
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
