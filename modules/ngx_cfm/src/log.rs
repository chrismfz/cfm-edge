//! `cfm_log_compare_v1`: the line this module makes of a request (`cfm_log`; NATIVE-LOG.md) next to the one that
//! CFM's `log-cfm.lua` made, which is still the one that is sent. Asked in the log phase.
//!
//! ```c
//! int cfm_log_compare_v1(void *r, const unsigned char *line, size_t len,
//!                        const unsigned char *unstorable, size_t unstorable_len,
//!                        unsigned char *out, size_t cap);
//! ```
//!
//! `line`: the Lua's, with its LF. `unstorable`: `ngx.ctx.cfm_micro_unstorable`; NULL: none. 0 they are the same;
//! more: they are not, and so many bytes of `out` name the columns and keys that differ, a `,` between them (never
//! a value). -2 not a call this engine knows.

use core::ffi::{c_int, c_void};
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};

use cfm_log::Request;
use ngx::ffi::{ngx_hash_key, ngx_http_get_variable, ngx_http_request_t, ngx_list_t, ngx_str_t, ngx_table_elt_t};

use crate::shared::str_of;

const BAD_CALL: c_int = -2;

/// How many lines of one name lua-resty-core's `ngx.header` reads.
const SET_COOKIES: usize = 100;

struct Live<'a> {
    r: *mut ngx_http_request_t,
    unstorable: Option<&'a [u8]>,
}

/// The lines of a list of headers nginx keeps, but for those it took out (a `hash` of 0).
///
/// # Safety
/// `list` is the request's own, alive for `'a`.
unsafe fn lines<'a>(list: &ngx_list_t, all: bool) -> Vec<(&'a [u8], &'a [u8])> {
    let mut v = Vec::new();
    let mut part: *const _ = &list.part;
    // SAFETY: nginx's list: parts of `nelts` elements each
    unsafe {
        while !part.is_null() {
            let elts = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts {
                let h = &*elts.add(i);
                if all || h.hash != 0 {
                    // nginx's own strings, alive with the request
                    let s = |s: &ngx_str_t| -> &'a [u8] {
                        if s.data.is_null() { &[] } else { core::slice::from_raw_parts(s.data, s.len) }
                    };
                    v.push((s(&h.key), s(&h.value)));
                }
            }
            part = (*part).next;
        }
    }
    v
}

impl Live<'_> {
    fn answer(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        // SAFETY: the live request's own list
        unsafe { lines(&(*self.r).headers_out.headers, false) }.into_iter()
    }
}

impl Request for Live<'_> {
    fn var(&self, name: &str) -> Option<&[u8]> {
        // SAFETY: a live request, in its worker's thread; nginx only reads the name. A value is in the request's pool, or
        // its own memory, or static
        unsafe {
            let data = name.as_ptr() as *mut u8;
            let mut s = ngx_str_t { len: name.len(), data };
            let v = ngx_http_get_variable(self.r, &mut s, ngx_hash_key(data, name.len()));
            if v.is_null() || (*v).not_found() != 0 {
                return None;
            }
            let len = (*v).len() as usize;
            Some(if len == 0 || (*v).data.is_null() { &[] } else { core::slice::from_raw_parts((*v).data, len) })
        }
    }

    fn headers(&self) -> Vec<(&[u8], &[u8])> {
        // SAFETY: as above
        unsafe { lines(&(*self.r).headers_in.headers, true) }
    }

    fn set_cookies(&self) -> Vec<&[u8]> {
        self.answer().filter(|h| h.0.eq_ignore_ascii_case(b"set-cookie")).map(|h| h.1).take(SET_COOKIES).collect()
    }

    fn location(&self) -> Option<&[u8]> {
        self.answer().find(|h| h.0.eq_ignore_ascii_case(b"location")).map(|h| h.1)
    }

    fn args(&self) -> &[u8] {
        // SAFETY: as above
        unsafe { str_of(&(*self.r).args) }
    }

    fn body(&self, most: usize) -> Option<Vec<u8>> {
        // SAFETY: nginx's own body, alive with the request
        unsafe {
            let rb = (*self.r).request_body;
            if rb.is_null() || !(*rb).temp_file.is_null() {
                return None;
            }
            let mut all = Vec::new();
            let mut cl = (*rb).bufs;
            while !cl.is_null() {
                let b = (*cl).buf;
                if !b.is_null() && !(*b).pos.is_null() && (*b).last > (*b).pos {
                    let n = (*b).last.offset_from((*b).pos) as usize;
                    if all.len() + n > most {
                        return None;
                    }
                    all.extend_from_slice(core::slice::from_raw_parts((*b).pos, n));
                }
                cl = (*cl).next;
            }
            Some(all)
        }
    }

    fn unstorable(&self) -> Option<&[u8]> {
        self.unstorable
    }
}

thread_local! {
    static LINE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for; `line` and `unstorable` point to their bytes and `out` to `cap`, for the
/// length of the call. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_log_compare_v1(
    r: *mut c_void,
    line: *const u8,
    len: usize,
    unstorable: *const u8,
    unstorable_len: usize,
    out: *mut u8,
    cap: usize,
) -> c_int {
    if r.is_null() || line.is_null() || out.is_null() {
        return BAD_CALL;
    }
    // SAFETY: the caller's word (above)
    unsafe {
        let theirs = core::slice::from_raw_parts(line, len);
        let unstorable = (!unstorable.is_null()).then(|| core::slice::from_raw_parts(unstorable, unstorable_len));
        LINE.with_borrow_mut(|ours| {
            // a line that nobody sends does not cost the worker
            let names = catch_unwind(AssertUnwindSafe(|| {
                ours.clear();
                cfm_log::line(&Live { r: r as *mut ngx_http_request_t, unstorable }, ours);
                if ours == theirs { String::new() } else { cfm_log::differences(ours, theirs).join(",") }
            }));
            let names = names.unwrap_or_else(|_| "panic".into());
            let n = names.len().min(cap);
            core::ptr::copy_nonoverlapping(names.as_ptr(), out, n);
            n as c_int
        })
    }
}
