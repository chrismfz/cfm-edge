//! The C ABI an nginx module (or LuaJIT's FFI) calls. One handle per request
//! body: `cfm_body_new`, `cfm_body_feed` per chunk, then `cfm_body_finish`
//! (which frees it) or `cfm_body_free` (a request that ended early).
//! A NULL handle or buffer is a no-op, never a crash; nothing here panics on
//! input, and the release build aborts rather than unwind across the ABI.

use crate::markers::Needles;
use crate::{Limits, Policy, Scanner};
use std::sync::OnceLock;

fn needles() -> &'static Needles {
    static N: OnceLock<Needles> = OnceLock::new();
    N.get_or_init(Needles::new)
}

/// An opaque scan in progress.
pub struct CfmBody(Scanner<'static>);

/// # Safety
/// `p` is NULL or points at `len` readable bytes that outlive the use.
unsafe fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if p.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller's contract above
        unsafe { std::slice::from_raw_parts(p, len) }
    }
}

/// Start a scan for a body of this Content-Type (`ct_len` bytes, any case).
///
/// # Safety
/// `ct` is NULL or points at `ct_len` readable bytes (read only during the
/// call).
#[no_mangle]
pub unsafe extern "C" fn cfm_body_new(ct: *const u8, ct_len: usize) -> *mut CfmBody {
    let s = Scanner::new(
        needles(),
        // SAFETY: the contract above
        unsafe { bytes(ct, ct_len) },
        Limits::default(),
        Policy::default(),
    );
    Box::into_raw(Box::new(CfmBody(s)))
}

/// Feed the next `len` bytes of the body.
///
/// # Safety
/// `h` is NULL or a handle from `cfm_body_new` not yet finished or freed, used
/// by one thread at a time; `data` is NULL or points at `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cfm_body_feed(h: *mut CfmBody, data: *const u8, len: usize) {
    if h.is_null() {
        return;
    }
    // SAFETY: `h` came from cfm_body_new and was not finished or freed
    let h = unsafe { &mut *h };
    // SAFETY: the contract above
    h.0.feed(unsafe { bytes(data, len) });
}

/// End the scan, free the handle, and write its summary line into `out`
/// (at most `cap` bytes, not NUL-terminated). Returns the line's full length,
/// which is more than `cap` when it was cut. This is the whole `summary()`,
/// cut at `cap`: ngx_cfm does not use it (it calls `summary_max`, which drops
/// whole parts and keeps the evidence); a C caller with a size limit should
/// not rely on the bytes past a cut.
///
/// # Safety
/// `h` is NULL or a handle from `cfm_body_new` not yet finished or freed (it
/// is freed here); `out` is NULL or points at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cfm_body_finish(h: *mut CfmBody, out: *mut u8, cap: usize) -> usize {
    if h.is_null() {
        return 0;
    }
    // SAFETY: `h` came from cfm_body_new and is given back here exactly once
    let h = unsafe { Box::from_raw(h) };
    let line = h.0.finish().summary();
    if !out.is_null() && cap > 0 {
        let n = line.len().min(cap);
        // SAFETY: the caller passes `cap` writable bytes at `out`
        unsafe { std::ptr::copy_nonoverlapping(line.as_ptr(), out, n) };
    }
    line.len()
}

/// Free a scan that will not be finished.
///
/// # Safety
/// `h` is NULL or a handle from `cfm_body_new` not yet finished or freed.
#[no_mangle]
pub unsafe extern "C" fn cfm_body_free(h: *mut CfmBody) {
    if !h.is_null() {
        // SAFETY: `h` came from cfm_body_new and is given back here exactly once
        drop(unsafe { Box::from_raw(h) });
    }
}
