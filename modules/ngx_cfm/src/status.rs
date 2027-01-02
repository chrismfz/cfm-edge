//! `cfm_native_status_v1`: what this module's parts do, as one JSON object
//! (NATIVE-GEO.md, "The native module's status"). CFM's Lua serves it at an
//! address of its admin, and CFM looks for the name in the binary to know
//! that `cfm_geo_table` and its status are there.
//!
//! `{"v":1,"geo":{...},"fp":{"state":"on","tuple":true},"clear":{"guard":true},"tables":{...},"cache":{...},"cache_pages":{...},"answers":{...},"waf_excludes":{...},"waf":{"rate_lost":0},"throttle":{...},"log":{...},"uploads":{...},"flow":{...},"ask":{...},"post":{...},"http3":{...}}`. A part that has no status
//! (`certs`, `body`; `waf` without `cfm_waf_rules`) is not in it: absent is "not reported", never "off". It holds
//! counts, times, sizes, a path and reasons, nothing of any visitor. It reads
//! the shared memory without a lock and walks over no table.

use core::ffi::c_int;
use core::fmt::Write;
use core::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set once this process has its parts: before that (the master, a
/// configuration test) there is nothing to report.
pub static READY: AtomicBool = AtomicBool::new(false);

/// `s` as a JSON string.
pub fn text(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                o.push('\\');
                o.push(c);
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

/// The status, into `out`. Returns its length; one above `cap` means that
/// nothing was written and how much room it needs. 0: nothing to report.
///
/// # Safety
/// `out` is writable for `cap` bytes, or null with a `cap` of 0. In the
/// worker's own thread (LuaJIT's FFI).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_native_status_v1(out: *mut u8, cap: usize) -> c_int {
    if !READY.load(Ordering::Relaxed) {
        return 0;
    }
    let mut o = String::with_capacity(1024);
    o.push_str(r#"{"v":1,"geo":"#);
    crate::geo::status(&mut o);
    o.push_str(r#","fp":"#);
    crate::fp::status(&mut o);
    let _ = write!(o, r#","clear":{{"guard":{}}}"#, crate::guard::ON.load(Ordering::Relaxed));
    o.push_str(r#","tables":"#);
    crate::tables::status(&mut o);
    o.push_str(r#","cache":"#);
    crate::cache::status(&mut o);
    if o.pop() == Some('}') {
        let _ = write!(o, r#","keep":{},"hide_consent":{}}}"#, crate::cache::keeps(), crate::cache::hides());
    }
    o.push_str(r#","cache_pages":"#);
    crate::cache::pages_status(&mut o);
    o.push_str(r#","answers":"#);
    crate::answers::status(&mut o);
    o.push_str(r#","waf_excludes":"#);
    crate::waf_excludes::status(&mut o);
    if let Some(n) = crate::waf_rate::WAF.lost() {
        let _ = write!(o, r#","waf":{{"rate_lost":{n}}}"#);
    }
    // null: no `cfm_throttle on`
    let lost = crate::waf_rate::THROTTLE.lost().map_or("null".into(), |n| n.to_string());
    let _ = write!(o, r#","throttle":{{"lost":{lost}}}"#);
    o.push_str(r#","log":"#);
    crate::log::status(&mut o);
    o.push_str(r#","uploads":"#);
    crate::log::uploads_status(&mut o);
    o.push_str(r#","flow":"#);
    crate::flow::status(&mut o);
    o.push_str(r#","ask":"#);
    crate::ask::status(&mut o);
    o.push_str(r#","post":"#);
    crate::post::status(&mut o);
    o.push_str(r#","http3":"#);
    crate::http3::status(&mut o);
    o.push_str(r#","node":"#);
    crate::node::status(&mut o);
    o.push_str(r#","waf_settings":"#);
    crate::waf_settings::status(&mut o);
    o.push('}');
    if !out.is_null() && o.len() <= cap {
        // SAFETY: the caller's buffer, large enough
        unsafe { ptr::copy_nonoverlapping(o.as_ptr(), out, o.len()) };
    }
    o.len() as c_int
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_is_a_json_string() {
        let mut o = String::new();
        super::text(&mut o, "a\"b\\c\nd");
        assert_eq!(o, r#""a\"b\\c\u000ad""#);
    }
}
