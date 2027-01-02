//! `cfm_clear_check_v1` and `cfm_clear_mint_v1`: CFM's clearance cookie, checked and made
//! (NATIVE-CLEARANCE.md; `cfm_clear`). CFM's Lua calls them; which cookie it asks about and
//! what an answer means stays there. No directive: they keep nothing and read nothing but
//! what they are given.
//!
//! ```c
//! int cfm_clear_check_v1(const unsigned char *token, size_t token_len,
//!                        const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len,
//!                        const unsigned char *scope, size_t scope_len,
//!                        const unsigned char *secret, size_t secret_len, int64_t now);
//! int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len,
//!                       const unsigned char *scope, size_t scope_len,
//!                       const unsigned char *secret, size_t secret_len, int64_t exp,
//!                       unsigned char *out, size_t cap);
//! ```
//!
//! `check`: 0 valid until after `now`; 1 no token, 2 no secret, 3 not one of ours, 4 expired,
//! 5 another address, 6 another host, 7 another scope (`cfm_clear::Verdict`). The mint: the
//! token's length, or -1, none made (no secret, no such time, a `|` in a field, a token past 4096
//! bytes or `cap`, no randomness).

use core::ffi::c_int;
use core::ptr;
use std::fmt::Write;

use cfm_clear::Bound;
use cfm_flow::seen::{goes_to_a_page, json};
use cfm_waf::sha256::digest;
use ngx::ffi::{NGX_LOG_WARN, ngx_http_request_t, ngx_time};
use ngx::ngx_log_error;

use crate::flow::{self, var};
use crate::shared::{safe, str_of};

unsafe extern "C" {
    /// OpenSSL's; 1 when all `n` bytes are random.
    fn RAND_bytes(buf: *mut u8, n: c_int) -> c_int;
    fn ERR_clear_error();
}

/// The caller's bytes; none for a null pointer.
///
/// # Safety
/// `p` is null or readable for `n` bytes, for as long as the result is used.
unsafe fn bytes<'a>(p: *const u8, n: usize) -> &'a [u8] {
    if p.is_null() || n > isize::MAX as usize {
        return &[];
    }
    // SAFETY: as above
    unsafe { core::slice::from_raw_parts(p, n) }
}

/// See the module's text.
///
/// # Safety
/// Each pointer is null or readable for its length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_clear_check_v1(
    token: *const u8,
    token_len: usize,
    ip: *const u8,
    ip_len: usize,
    host: *const u8,
    host_len: usize,
    scope: *const u8,
    scope_len: usize,
    secret: *const u8,
    secret_len: usize,
    now: i64,
) -> c_int {
    // SAFETY: the caller's strings, used only in this call
    let (token, b) = unsafe {
        (
            bytes(token, token_len),
            Bound {
                ip: bytes(ip, ip_len),
                host: bytes(host, host_len),
                scope: bytes(scope, scope_len),
                secret: bytes(secret, secret_len),
            },
        )
    };
    cfm_clear::check(token, &b, now, &digest) as c_int
}

/// See the module's text.
///
/// # Safety
/// Each pointer is null or readable for its length; `out` is writable for `cap` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_clear_mint_v1(
    ip: *const u8,
    ip_len: usize,
    host: *const u8,
    host_len: usize,
    scope: *const u8,
    scope_len: usize,
    secret: *const u8,
    secret_len: usize,
    exp: i64,
    out: *mut u8,
    cap: usize,
) -> c_int {
    let mut raw = [0u8; 16];
    // SAFETY: 16 bytes of ours
    if unsafe { RAND_bytes(raw.as_mut_ptr(), raw.len() as c_int) } != 1 {
        // SAFETY: this thread's error queue, which nginx's next TLS call would report as its own
        unsafe { ERR_clear_error() };
        return -1;
    }
    // SAFETY: the caller's strings, used only in this call
    let b = unsafe {
        Bound {
            ip: bytes(ip, ip_len),
            host: bytes(host, host_len),
            scope: bytes(scope, scope_len),
            secret: bytes(secret, secret_len),
        }
    };
    match cfm_clear::mint(&b, exp, &cfm_clear::base64(&raw), &digest) {
        Some(t) if !out.is_null() && t.len() <= cap => {
            // SAFETY: room for it, in the caller's buffer
            unsafe { ptr::copy_nonoverlapping(t.as_ptr(), out, t.len()) };
            t.len() as c_int
        }
        _ => -1,
    }
}

/// Seconds between two signs of life of a cleared client.
const THERE_SECS: u32 = 120;

/// How many pages a cleared client goes to in a minute, as CFM's `cfm_pcw.lua` counts them: evidence for the log, nothing follows from it.
const PACE_MS: u32 = 60_000;
const HARDEN: c_int = 30;
const DENY: c_int = 60;
const SAY_SECS: u32 = 300;

/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn pace(r: *mut ngx_http_request_t, ip: &[u8], host: &[u8], now: u64) {
    // SAFETY: as above; the bytes of slices that live through the call
    unsafe {
        if !matches!(str_of(&(*r).method_name), b"GET" | b"HEAD") {
            return;
        }
        let purpose = match var(r, "http_sec_purpose") {
            b"" => var(r, "http_purpose"),
            p => p,
        };
        if !goes_to_a_page(var(r, "http_accept"), var(r, "http_sec_fetch_dest"), purpose) {
            return;
        }
        // (no rule of the WAF has the number 0)
        let n = crate::waf_rate::cfm_waf_rate_v1(0, host.as_ptr(), host.len(), ip.as_ptr(), ip.len(), PACE_MS);
        let verdict = if n >= DENY { "would_deny" } else { "would_harden" };
        let (ip, host) = (safe(ip), safe(host));
        if n >= HARDEN && flow::first_in(&format!("pcw|{ip}|{host}|{verdict}"), now, SAY_SECS) {
            let log = (*(*r).connection).log;
            ngx_log_error!(NGX_LOG_WARN, log, "[cfm_pcw] post_clearance_burst ip={} host={} navs={} window=60 verdict={}", ip, host, n, verdict);
        }
    }
}

/// A cleared client's request passes (get.rs): its cookie is made anew, for as long again, and the daemon hears now and then that it is there.
/// Without a new one it keeps the one it has.
///
/// # Safety
/// `r` is live, its headers not sent.
pub unsafe fn refresh(r: *mut ngx_http_request_t) {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        let Some(node) = crate::node::held().and_then(|n| n.whole()) else { return };
        let (ip, host) = (str_of(&(*(*r).connection).addr_text), var(r, "host"));
        let b = Whose { host, scope: "web", cookie: "cfm_clearance" };
        renew(r, &b, var(r, "cookie_cfm_clearance"), (node.life, node.refresh), true);
        if node.cadence {
            pace(r, ip, &cfm_clear::normalize_host(host), ngx_time() as u64);
        }
    }
}

/// What a clearance is for, and its cookie's name.
pub struct Whose<'a> {
    pub host: &'a [u8],
    pub scope: &'a str,
    pub cookie: &'a str,
}

/// The cookie is made anew, for `life` seconds again. `had`: the client's, which goes out again where there can be no new one (`anew`: there is to be). `touch`: the daemon hears
/// now and then that it is there.
///
/// # Safety
/// As [`refresh`]'s.
pub unsafe fn renew(r: *mut ngx_http_request_t, whose: &Whose, had: &[u8], (life, anew): (u32, bool), touch: bool) {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        let (ip, host, now) = (str_of(&(*(*r).connection).addr_text), whose.host, ngx_time() as i64);
        let mut token = None;
        if anew {
            crate::ask::with_token(|secret| {
                let mut raw = [0u8; 16];
                if RAND_bytes(raw.as_mut_ptr(), raw.len() as c_int) != 1 {
                    ERR_clear_error();
                    return;
                }
                let b = Bound { ip, host, scope: whose.scope.as_bytes(), secret };
                token = cfm_clear::mint(&b, now + i64::from(life), &cfm_clear::base64(&raw), &digest);
            });
        }
        let more = format!("; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}", life, if var(r, "scheme") == b"https" { "; Secure" } else { "" });
        let line = [whose.cookie.as_bytes(), b"=", token.as_deref().unwrap_or(had), more.as_bytes()].concat();
        flow::header(r, "Set-Cookie", &line, "set-cookie");
        // (the guard takes out what a site says of this cookie)
        crate::guard::ours(r, &line);
        let host = cfm_clear::normalize_host(host);
        let more = if whose.scope == "web" { String::new() } else { format!("|{}", whose.scope) };
        let who = format!("{}|{}{more}", String::from_utf8_lossy(ip), String::from_utf8_lossy(&host));
        if touch && flow::first_in(&who, now as u64, THERE_SECS) {
            let mut body = String::from("{\"ip\":");
            json(&mut body, ip);
            body.push_str(",\"host\":");
            json(&mut body, &host);
            let _ = write!(body, ",\"scope\":\"{}\",\"ttl_sec\":{life}}}", whose.scope);
            crate::ask::tell(b"/nginx/ok/touch", body.as_bytes());
        }
    }
}
