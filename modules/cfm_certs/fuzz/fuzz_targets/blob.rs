//! A blob as shared memory could hold it after any corruption: open and
//! every read must never panic or read out of bounds (ASan). open_trusted
//! (no per-entry loops) the same on any bytes, and with open's answers
//! wherever open succeeds.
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
            // open_trusted on a blob open passed: the same answers
            let t = BlobView::open_trusted(buf).expect("open passed, open_trusted must");
            for (_, name, _) in v.names() {
                let mut s = b"x.".to_vec();
                s.extend_from_slice(name);
                assert_eq!(t.lookup_match(name), v.lookup_match(name));
                assert_eq!(t.lookup_match(&s), v.lookup_match(&s));
                assert_eq!(t.lookup(&s), v.lookup(&s));
            }
        }
        // open_trusted on any bytes: no panic, whatever it answers
        if let Ok(t) = BlobView::open_trusted(buf) {
            let _ = t.version();
            for (_, name, pair) in t.names() {
                let _ = t.pair(pair);
                let mut s = b"x.".to_vec();
                s.extend_from_slice(name);
                if let Some((_, _, p)) = t.lookup_match(&s) {
                    let _ = t.pair(p);
                }
                let _ = t.lookup(name);
            }
            let _ = t.lookup(b"a.example");
        }
    }
});
