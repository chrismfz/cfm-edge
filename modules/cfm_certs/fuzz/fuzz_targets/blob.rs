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
            // open_trusted on a blob open passed answers as the index the
            // blob decodes to (open is open_trusted plus loops, so comparing
            // the two views would prove nothing)
            let t = BlobView::open_trusted(buf).expect("open passed, open_trusted must");
            let ix = cfm_certs::Index::from_blob(&v);
            for (_, name, _) in v.names() {
                let mut s = b"x.".to_vec();
                s.extend_from_slice(name);
                for q in [name, &s[..]] {
                    let want = ix.lookup(q).map(|p| (p.cert_pem.as_bytes(), p.key_pem.as_bytes()));
                    let got = t.lookup(q);
                    // from_blob reads the PEMs lossily (UTF-8): compare only
                    // what is valid UTF-8 on both sides
                    if let (Some(w), Some(g)) = (want, got) {
                        if std::str::from_utf8(g.0).is_ok() && std::str::from_utf8(g.1).is_ok() {
                            assert_eq!(w, g);
                        }
                    } else {
                        assert_eq!(want.is_some(), got.is_some());
                    }
                }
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
