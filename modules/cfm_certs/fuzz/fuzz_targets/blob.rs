//! A blob as shared memory could hold it after any corruption: open and
//! every read must never panic or read out of bounds (ASan).
#![no_main]
use cfm_certs::BlobView;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // the magic in front, so the fuzzer gets past it at once
    let mut b = b"CFMCERT1".to_vec();
    b.extend_from_slice(data);
    for buf in [&b[..], data] {
        if let Ok(v) = BlobView::open(buf) {
            let _ = v.version();
            for (_, name, pair) in v.names() {
                let _ = v.lookup(name);
                let _ = v.pair(pair);
                let mut s = b"x.".to_vec();
                s.extend_from_slice(name);
                let _ = v.lookup(&s);
                // the FFI's path: the matched entry must be lookup_id's
                assert_eq!(v.lookup_match(&s).map(|(_, _, p)| p), v.lookup_id(&s));
            }
            let _ = v.lookup(b"a.example");
            let _ = v.pair(usize::MAX);
        }
    }
});
