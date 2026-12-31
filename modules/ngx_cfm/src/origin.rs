//! `cfm_origin <port>;` in an `upstream` block: the site's own web server, at the address that the visitor came to
//! (NATIVE-FLOW.md, "Step 6").
//!
//! A CFM edge stands in front of the web server of the same machine, and a site with an address of its own is served at
//! that address only. So the upstream's one peer is the connection's local address (`$server_addr`), with the port that
//! the directive names; where it has none (a unix socket), 127.0.0.1. The block's `server` line is a placeholder,
//! as nginx wants one; nothing connects to it.
//!
//! **Everything after that is nginx's own.** The peer is made by `ngx_http_upstream_create_round_robin_peer`, which nginx
//! uses for a `proxy_pass` to an address in a variable. Whether a connection is kept for the next request is the block's `keepalive`,
//! which asks here for the address and compares it: a kept connection serves only the address it was made to. Where the
//! server had closed it, nginx takes another, until one works or a new one fails; that one is not tried again.
//!
//! nginx compares addresses, never the site or the TLS name a connection was opened for, and the sites of an address belong to
//! different people: **the upstreams say `keepalive 0`** (CFM's `docs/proxy-performance.md`).

use core::ffi::{c_char, c_void};
use core::ptr;

use ngx::ffi::{
    NGX_LOG_EMERG, NGX_OK, ngx_command_t, ngx_conf_t, ngx_connection_local_sockaddr, ngx_http_conf_ctx_t, ngx_http_request_t,
    ngx_http_upstream_create_round_robin_peer, ngx_http_upstream_module, ngx_http_upstream_resolved_t, ngx_http_upstream_srv_conf_t,
    ngx_inet_set_port, ngx_int_t, ngx_palloc, ngx_pcalloc, ngx_pnalloc, ngx_sock_ntop, ngx_str_t, sockaddr, sockaddr_in,
};
use ngx::http::HttpModuleMainConf;
use ngx::ngx_conf_log_error;

use crate::Module;
use crate::shared::str_of;

const ERROR: ngx_int_t = -1;
/// `NGX_CONF_ERROR`
const CONF_ERROR: *mut c_char = usize::MAX as *mut c_char;
/// The longest address with its port, "[…]:65535", an IPv4 one inside IPv6 included.
const TEXT: usize = 64;

/// `cfm_origin <port>;`
///
/// # Safety
/// nginx calls it with the configuration being parsed, inside an `upstream` block.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, _conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above: the block's srv_conf has the upstream module's configuration
    unsafe {
        let args = core::slice::from_raw_parts((*(*cf).args).elts as *const ngx_str_t, (*(*cf).args).nelts);
        let port = core::str::from_utf8(str_of(&args[1])).ok().filter(|p| p.bytes().all(|b| b.is_ascii_digit())).and_then(|p| p.parse::<u16>().ok()).filter(|p| *p != 0);
        let Some(port) = port else {
            ngx_conf_log_error!(NGX_LOG_EMERG, cf, "cfm_origin: a port, 1 to 65535");
            return CONF_ERROR;
        };
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        let us = *(*ctx).srv_conf.add((*ptr::addr_of!(ngx_http_upstream_module)).ctx_index) as *mut ngx_http_upstream_srv_conf_t;
        if (*us).peer.init_upstream.is_some() {
            ngx_conf_log_error!(NGX_LOG_EMERG, cf, "cfm_origin: the upstream has a balancer already");
            return CONF_ERROR;
        }
        let Some(m) = Module::main_conf_mut(&*cf) else { return CONF_ERROR };
        m.origins.push(us);
        (*us).peer.init_upstream = Some(init_upstream);
        (*us).peer.data = port as usize as *mut c_void;
        ptr::null_mut()
    }
}

/// The block is read: nginx's `keepalive` puts itself before what is set here.
unsafe extern "C" fn init_upstream(_cf: *mut ngx_conf_t, us: *mut ngx_http_upstream_srv_conf_t) -> ngx_int_t {
    // SAFETY: nginx calls it once with the upstream whose `cfm_origin` was read
    unsafe { (*us).peer.init = Some(init_peer) };
    NGX_OK as ngx_int_t
}

/// Everything is read. What stands behind `cfm_origin` in its block can take its place (nginx only warns), and requests would go to
/// the placeholder; and a `zone` takes what [`directive`] left for a list of servers.
///
/// # Safety
/// nginx calls it at the end of the http block, with the upstreams that [`directive`] saw.
pub unsafe fn check(cf: *mut ngx_conf_t, origins: &[*mut ngx_http_upstream_srv_conf_t]) -> bool {
    for &us in origins {
        // SAFETY: as above
        let (us, name) = unsafe { (&*us, String::from_utf8_lossy(str_of(&(*us).host))) };
        if us.peer.init_upstream.map(|f| f as usize) != Some(init_upstream as *const () as usize) {
            ngx_conf_log_error!(NGX_LOG_EMERG, cf, "cfm_origin: the upstream \"{}\" has another balancer too", name);
            return false;
        }
        if !us.shm_zone.is_null() {
            ngx_conf_log_error!(NGX_LOG_EMERG, cf, "cfm_origin: the upstream \"{}\" cannot have a zone", name);
            return false;
        }
    }
    true
}

/// A request goes to the site.
unsafe extern "C" fn init_peer(r: *mut ngx_http_request_t, us: *mut ngx_http_upstream_srv_conf_t) -> ngx_int_t {
    // SAFETY: nginx calls it with a live request whose upstream is being set up; what is placed in the request's pool lives as
    // long as the request does
    unsafe {
        let (pool, port) = ((*r).pool, (*us).peer.data as usize as u16);
        // asks the system, where the listening socket has no address of its own
        if ngx_connection_local_sockaddr((*r).connection, ptr::null_mut(), 0) != NGX_OK as ngx_int_t {
            return ERROR;
        }
        let (own, len) = ((*(*r).connection).local_sockaddr, (*(*r).connection).local_socklen);
        let family = if own.is_null() { 0 } else { (*own).sa_family as i32 };
        // (a port is put in place: the connection's own address stays as it is)
        let (to, len) = if family == ngx::ffi::AF_INET as i32 || family == ngx::ffi::AF_INET6 as i32 {
            let to = ngx_palloc(pool, len as usize) as *mut sockaddr;
            if to.is_null() {
                return ERROR;
            }
            ptr::copy_nonoverlapping(own as *const u8, to as *mut u8, len as usize);
            (to, len)
        } else {
            let to = ngx_pcalloc(pool, size_of::<sockaddr_in>()) as *mut sockaddr_in;
            if to.is_null() {
                return ERROR;
            }
            (*to).sin_family = ngx::ffi::AF_INET as _;
            (*to).sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            (to as *mut sockaddr, size_of::<sockaddr_in>() as _)
        };
        ngx_inet_set_port(to, port);
        let text = ngx_pnalloc(pool, TEXT) as *mut u8;
        let ur = ngx_pcalloc(pool, size_of::<ngx_http_upstream_resolved_t>()) as *mut ngx_http_upstream_resolved_t;
        if text.is_null() || ur.is_null() {
            return ERROR;
        }
        let name = ngx_str_t { len: ngx_sock_ntop(to, len, text, TEXT, 1), data: text };
        (*ur).sockaddr = to;
        (*ur).socklen = len;
        (*ur).naddrs = 1;
        (*ur).port = port;
        (*ur).host = name;
        (*ur).name = name;
        // (nginx reuses what stands here, and a new request has nothing)
        (*(*r).upstream).peer.data = ptr::null_mut();
        ngx_http_upstream_create_round_robin_peer(r, ur)
    }
}
