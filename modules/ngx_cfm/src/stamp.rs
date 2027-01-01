//! `$cfm_tls_stamp`: what the client's connection says of it, in one text, for the header that CFM's daemon reads with a solved challenge
//! (`proxy_set_header X-CFM-TLS $cfm_tls_stamp;` on `/__cfm_verify`). The text is the crate's: `cfm_flow::stamp`.
//!
//! Not found without TLS, with `cfm_fp off;`, and behind a trusted proxy: the connection is the proxy's then, and every visitor of a site
//! behind it would have one fingerprint. nginx sends no header for it then, and a client's own never goes on, for the directive names it.

use ngx::core::Status;
use ngx::ffi::{ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_pnalloc};

use cfm_flow::stamp::{Connection, stamp};

use crate::shared::str_of;
use crate::flow::var;

/// # Safety
/// nginx asks for a variable of a live request.
pub unsafe extern "C" fn variable(r: *mut ngx_http_request_t, v: *mut ngx_http_variable_value_t, _: usize) -> ngx_int_t {
    // SAFETY: as above; the request's own strings, used only in this call, and a copy of the text in its pool
    unsafe {
        let v = &mut *v;
        v.set_not_found(1);
        let peer: &[u8] = var(r, "realip_remote_addr");
        if (*(*r).connection).ssl.is_null() || !peer.is_empty() && peer != str_of(&(*(*r).connection).addr_text) {
            return Status::NGX_OK.into();
        }
        let Some(text) = stamp(&Connection {
            tuple: var(r, "cfm_tls_tuple"),
            ja4: var(r, "cfm_ja4"),
            ja4n: var(r, "cfm_ja4n"),
            h2fp: var(r, "cfm_h2fp"),
            rtt: var(r, "cfm_tls_rtt"),
            syn: var(r, "cfm_syn"),
        }) else {
            return Status::NGX_OK.into();
        };
        let p = ngx_pnalloc((*r).pool, text.len()) as *mut u8;
        if p.is_null() {
            return Status::NGX_ERROR.into();
        }
        core::ptr::copy_nonoverlapping(text.as_ptr(), p, text.len());
        v.set_valid(1);
        v.set_no_cacheable(1);
        v.set_not_found(0);
        v.set_len(text.len() as u32);
        v.data = p;
    }
    Status::NGX_OK.into()
}
