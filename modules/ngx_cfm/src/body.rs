//! A request's body on its way (NATIVE-FLOW.md, step 5.6): is there one, is it read before the request goes on, the reading, and what the WAF gets of it.
//! What decides is `cfm_flow::body`'s, without nginx.
//!
//! It is read as the Lua's `ngx.req.read_body()` reads it (`request.c`), so the site gets the same bytes the same way. Nothing here changes one.

use std::borrow::Cow;
use std::cell::Cell;
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;

use cfm_flow::body::Asked;
use ngx::core::Status;
use ngx::ffi::{NGX_HTTP_SPECIAL_RESPONSE, NGX_LOG_WARN, ngx_http_request_t, ngx_int_t, ngx_time};
use ngx::ngx_log_error;

use crate::flow::{self, var};
use crate::shared::str_of;
use crate::verdict::{BODY_CUT, Body};

/// May it have one? (One that names a body's type has the engine read more of the query.)
///
/// # Safety
/// `r` is live.
pub unsafe fn has(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe {
        // (HTTP/2 and 3 need name no length: nginx says `chunked` of a body that is still to come)
        (*r).headers_in.chunked() != 0
            || !matches!(var(r, "http_content_length"), b"" | b"0")
            || !var(r, "http_transfer_encoding").is_empty()
            || !var(r, "http_content_type").is_empty()
    }
}

/// Does `cfm.lua` read it before the request goes on?
///
/// # Safety
/// `r` is live, its method and address as they were sent.
pub unsafe fn wanted(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        cfm_flow::body::read(&Asked {
            method: str_of(&(*r).method_name),
            path: str_of(&(*r).uri),
            args: str_of(&(*r).args),
            ctype: var(r, "http_content_type"),
            // (nginx has refused one that is no number)
            length: core::str::from_utf8(var(r, "http_content_length")).ok().and_then(|n| n.parse().ok()),
            buffered: var(r, "cfm_body_buffered") == b"1",
        })
    }
}

unsafe extern "C" {
    /// `request.c`
    fn cfm_request_read_body(r: *mut ngx_http_request_t, read: Option<unsafe extern "C" fn(*mut ngx_http_request_t)>) -> ngx_int_t;
}

pub enum Reading {
    /// it is there
    Done,
    /// `read` runs when it is
    Waits,
    /// the request ends with this
    Ends(ngx_int_t),
}

/// Reads it, whole. `read` runs once: in this call, or later, when the handler has returned `NGX_DONE`.
///
/// # Safety
/// `r` is live, in this module's access handler; nobody else reads its body.
pub unsafe fn read(r: *mut ngx_http_request_t, read: unsafe extern "C" fn(*mut ngx_http_request_t)) -> Reading {
    // SAFETY: as above
    let rc = unsafe { cfm_request_read_body(r, Some(read)) };
    if rc >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t || rc == Status::NGX_ERROR.into() {
        Reading::Ends(rc)
    } else if rc == Status::NGX_AGAIN.into() {
        Reading::Waits
    } else {
        Reading::Done
    }
}

/// All of it that is in memory. None: there is none, or it lies in a file.
///
/// # Safety
/// `r` is live and its body read; used only while it lives.
pub unsafe fn memory<'a>(r: *mut ngx_http_request_t) -> Option<Cow<'a, [u8]>> {
    // SAFETY: as above; the chain nginx made of it, as a rule one buffer
    unsafe {
        let b = (*r).request_body.as_ref()?;
        if !b.temp_file.is_null() {
            return None;
        }
        let mut all: Cow<[u8]> = Cow::Borrowed(&[]);
        let mut c = b.bufs;
        while !c.is_null() {
            let (from, to) = ((*(*c).buf).pos, (*(*c).buf).last);
            if !from.is_null() && to > from {
                let part = core::slice::from_raw_parts(from, to.offset_from(from) as usize);
                if all.is_empty() {
                    all = Cow::Borrowed(part);
                } else {
                    all.to_mut().extend_from_slice(part);
                }
            }
            c = (*c).next;
        }
        (!all.is_empty()).then_some(all)
    }
}

/// The first of it, as much as the WAF gets; empty: there is none.
///
/// # Safety
/// As [`memory`]'s.
pub unsafe fn first<'a>(r: *mut ngx_http_request_t) -> Cow<'a, [u8]> {
    // SAFETY: as above
    unsafe {
        match memory(r) {
            Some(Cow::Borrowed(b)) => return Cow::Borrowed(&b[..b.len().min(BODY_CUT)]),
            Some(Cow::Owned(mut b)) => {
                b.truncate(BODY_CUT);
                return Cow::Owned(b);
            }
            None => (),
        }
        let Some(tf) = (*r).request_body.as_ref().and_then(|b| b.temp_file.as_ref()).filter(|f| f.file.fd >= 0) else { return Cow::Borrowed(&[]) };
        // nginx's own descriptor: it stays open
        let f = ManuallyDrop::new(File::from_raw_fd(tf.file.fd));
        let (mut all, mut n) = (vec![0; BODY_CUT], 0);
        while n < all.len() {
            match f.read_at(&mut all[n..], n as u64) {
                Ok(0) => break,
                Ok(more) => n += more,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                Err(_) => break,
            }
        }
        all.truncate(n);
        Cow::Owned(all)
    }
}

/// What the engine is given of a body that came through nginx's body filter; `first` is [`first`]'s.
///
/// # Safety
/// As [`memory`]'s.
pub unsafe fn told<'a>(r: *mut ngx_http_request_t, first: &'a [u8], read: bool) -> Body<'a> {
    // SAFETY: as above
    let line = |name| Some(unsafe { var(r, name) }).filter(|l| !l.is_empty() && !first.is_empty());
    Body { first, read, hits: line("cfm_waf_hits"), facts: line("cfm_body_facts") }
}

thread_local! {
    /// when it was last said that something differs
    static SAID: Cell<i64> = const { Cell::new(0) };
}

/// What `cfm.lua` made of a request with a body, next to what would have been made of it here: the names of what differs.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn compared(r: *mut ngx_http_request_t, names: &[&str]) {
    flow::body(if names.is_empty() { flow::BODY_SAME } else { flow::BODY_DIFFER });
    let now = ngx_time() as i64;
    if !names.is_empty() && SAID.replace(now) != now {
        // SAFETY: as above
        let log = unsafe { (*(*r).connection).log };
        ngx_log_error!(NGX_LOG_WARN, log, "[cfm] body_differ in={}", names.join(","));
    }
}
