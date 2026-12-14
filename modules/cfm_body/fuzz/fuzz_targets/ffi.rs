//! The C ABI as ngx_cfm calls it: new, feed per chunk, then finish into a
//! buffer of any size, or free. Never a crash; finish returns the whole
//! line's length and copies at most `cap` bytes of the same line.
#![no_main]
use cfm_body::ffi::{cfm_body_feed, cfm_body_finish, cfm_body_free, cfm_body_new};
use libfuzzer_sys::fuzz_target;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let Some((ct, body, cuts)) = common::split(data) else { return };
    let cap = cuts.first().copied().unwrap_or(4096) % 4097;
    let free_early = cuts.len() == 7;
    unsafe {
        let h = cfm_body_new(ct.as_ptr(), ct.len());
        assert!(!h.is_null());
        for c in common::chunks(body, &cuts) {
            cfm_body_feed(h, c.as_ptr(), c.len());
        }
        cfm_body_feed(h, std::ptr::null(), 5);
        if free_early {
            cfm_body_free(h);
            return;
        }
        let full = {
            let h2 = cfm_body_new(ct.as_ptr(), ct.len());
            cfm_body_feed(h2, body.as_ptr(), body.len());
            let mut big = vec![0u8; 1 << 20];
            let n = cfm_body_finish(h2, big.as_mut_ptr(), big.len());
            assert!(n <= big.len());
            big.truncate(n);
            common::check_summary(std::str::from_utf8(&big).unwrap(), body.len() as u64);
            big
        };
        let mut out = vec![0xAAu8; cap + 8];
        let n = cfm_body_finish(h, out.as_mut_ptr(), cap);
        assert_eq!(n, full.len());
        let w = n.min(cap);
        assert_eq!(&out[..w], &full[..w]);
        assert!(out[cap..].iter().all(|&b| b == 0xAA), "wrote past cap");
    }
    // SAFETY: a NULL handle and buffer are part of the contract
    assert_eq!(unsafe { cfm_body_finish(std::ptr::null_mut(), std::ptr::null_mut(), 0) }, 0);
});
