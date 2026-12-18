use cfm_certs::{encode, BlobError, BlobView, Dump, Entry, Index};

fn entry(n: &str, tag: &str) -> Entry {
    Entry {
        name: Some(n.into()),
        cert_pem: Some(format!(
            "-----BEGIN CERTIFICATE-----\n{tag}\n-----END CERTIFICATE-----\n"
        )),
        key_pem: Some(format!(
            "-----BEGIN EC PRIVATE KEY-----\n{tag}\n-----END EC PRIVATE KEY-----\n"
        )),
    }
}

fn sample() -> (Index, Vec<u8>) {
    let d = Dump {
        version: "v1".into(),
        complete: true,
        exact: vec![
            entry("a.gr", "A"),
            entry("www.a.gr", "A"),
            entry("b.gr", "B"),
        ],
        wild: vec![entry("a.gr", "W")],
        ..Dump::default()
    };
    let (ix, st) = Index::build(&d);
    assert_eq!((st.ok, st.fail), (4, 0));
    let b = encode(&ix).unwrap();
    (ix, b)
}

#[test]
fn round_trip_and_dedupe() {
    let (ix, b) = sample();
    let v = BlobView::open(&b).unwrap();
    assert_eq!(v.version(), b"v1");
    assert_eq!((v.n_exact(), v.n_wild(), v.n_pairs()), (3, 1, 3));
    assert_eq!(v.lookup_id(b"a.gr"), v.lookup_id(b"WWW.A.GR."));
    assert_ne!(v.lookup_id(b"a.gr"), v.lookup_id(b"x.a.gr"));
    // lookup_match names the entry lookup_id took, and says its kind
    for sni in [&b"a.gr"[..], b"WWW.A.GR.", b"x.a.gr", b"nope.example", b""] {
        assert_eq!(v.lookup_match(sni).map(|(_, _, p)| p), v.lookup_id(sni));
    }
    let m = |sni: &[u8]| v.lookup_match(sni).map(|(w, n, _)| (w, n.to_vec()));
    assert_eq!(m(b"WWW.A.GR."), Some((false, b"www.a.gr".to_vec())));
    assert_eq!(m(b"x.a.gr"), Some((true, b"a.gr".to_vec())));
    assert_eq!(m(b"nope.example"), None);
    assert!(v.lookup(b"c.gr").is_none());
    assert_eq!(cfm_certs::self_check(&ix, &b).unwrap(), 0);
    assert_eq!(v.names().count(), 4);
    // deterministic: the same index writes the same bytes, also an index
    // built anew (another map, another iteration order)
    assert_eq!(encode(&ix).unwrap(), b);
    for _ in 0..8 {
        let mut again = Index {
            version: ix.version.clone(),
            ..Index::default()
        };
        for (k, p) in &ix.exact {
            again.exact.insert(k.clone(), p.clone());
        }
        for (k, p) in &ix.wild {
            again.wild.insert(k.clone(), p.clone());
        }
        assert_eq!(encode(&again).unwrap(), b);
    }
}

#[test]
fn empty_index() {
    let b = encode(&Index::default()).unwrap();
    let v = BlobView::open(&b).unwrap();
    assert!(v.lookup(b"a.gr").is_none());
}

#[test]
fn pem_shape() {
    let mut d = Dump::default();
    let mut e = entry("a.gr", "A");
    e.key_pem = Some("not a key".into());
    d.exact.push(e);
    let mut e = entry("b.gr", "B");
    e.cert_pem = None;
    d.exact.push(e);
    let (ix, st) = Index::build(&d);
    assert!(ix.is_empty());
    assert_eq!(st.fail, 2);
}

#[test]
fn every_truncation_and_byte_flip_is_safe() {
    let (_, b) = sample();
    for n in 0..b.len() {
        assert!(BlobView::open(&b[..n]).is_err(), "truncated at {n}");
    }
    // a flipped byte may give a valid blob (in the data) or an error, never a panic
    for i in 0..b.len() {
        for x in [0x01u8, 0x80, 0xff] {
            let mut c = b.clone();
            c[i] ^= x;
            if let Ok(v) = BlobView::open(&c) {
                let _ = v.lookup(b"a.gr");
                let _ = v.lookup(b"x.a.gr");
                let _ = v.names().count();
            }
        }
    }
    let mut c = b.clone();
    c[0] = b'X';
    assert_eq!(BlobView::open(&c).unwrap_err(), BlobError::BadMagic);
}

#[test]
fn unsorted_table_is_refused() {
    let (_, mut b) = sample();
    // swap the first two exact records (12 bytes each, table at 44)
    let (r0, r1): (Vec<u8>, Vec<u8>) = (b[44..56].to_vec(), b[56..68].to_vec());
    b[44..56].copy_from_slice(&r1);
    b[56..68].copy_from_slice(&r0);
    assert_eq!(
        BlobView::open(&b).unwrap_err(),
        BlobError::Unsorted("exact")
    );
}

#[test]
fn long_names_cost_nothing_and_answer_nothing() {
    // a 200 KB dotted name: lookup_order would copy every suffix (quadratic)
    let long = "a.".repeat(100_000) + "example";
    let d = Dump {
        version: "v".into(),
        complete: true,
        exact: vec![entry(&long, "L"), entry("ok.example", "O")],
        wild: vec![entry(&long, "W")],
        ..Dump::default()
    };
    let t = std::time::Instant::now();
    let (ix, st) = Index::build(&d);
    assert_eq!(st.ok, 3);
    let b = encode(&ix).unwrap();
    assert_eq!(cfm_certs::self_check(&ix, &b).unwrap(), 0);
    let v = BlobView::open(&b).unwrap();
    assert!(v.lookup(long.as_bytes()).is_none());
    assert!(v.lookup(b"ok.example").is_some());
    assert!(
        t.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn from_blob_and_merge() {
    let (ix, b) = sample();
    let v = BlobView::open(&b).unwrap();
    let mut back = Index::from_blob(&v);
    assert_eq!(back, ix);
    let newer = Index::build(&Dump {
        version: "v2".into(),
        exact: vec![entry("c.gr", "C"), entry("a.gr", "A2")],
        ..Dump::default()
    })
    .0;
    back.merge(newer);
    assert_eq!(back.version, "v2");
    assert_eq!(back.exact.len(), 4);
    assert!(back.exact[&b"a.gr".to_vec()].cert_pem.contains("A2"));
    assert!(back.exact.contains_key(b"b.gr".as_slice()));
}

// open_trusted (ngx_cfm's lookup on a generation its process found good,
// ROADMAP §4 3b): the same answers as open on a good blob, and on any
// damaged one no panic, whatever the per-entry loops would have refused.
#[test]
fn open_trusted_answers_as_open_and_never_panics() {
    let (_, b) = sample();
    let full = BlobView::open(&b).unwrap();
    let trusted = BlobView::open_trusted(&b).unwrap();
    for sni in [&b"a.gr"[..], b"www.a.gr", b"b.gr", b"x.a.gr", b"none.gr", b"", b"A.GR."] {
        assert_eq!(trusted.lookup_match(sni), full.lookup_match(sni), "{sni:?}");
        assert_eq!(trusted.lookup(sni), full.lookup(sni), "{sni:?}");
    }
    assert_eq!(trusted.version(), full.version());
    for n in 0..b.len() {
        assert!(BlobView::open_trusted(&b[..n]).is_err(), "truncated at {n}");
    }
    for i in 0..b.len() {
        for x in [0x01u8, 0x80, 0xff] {
            let mut c = b.clone();
            c[i] ^= x;
            if let Ok(v) = BlobView::open_trusted(&c) {
                for sni in [&b"a.gr"[..], b"x.a.gr", b"b.gr", b"www.a.gr"] {
                    let m = v.lookup_match(sni);
                    let _ = v.lookup(sni);
                    if let Some((_, _, p)) = m {
                        let _ = v.pair(p);
                    }
                }
                let _ = v.names().count();
                if let Ok(f) = BlobView::open(&c) {
                    for sni in [&b"a.gr"[..], b"x.a.gr", b"b.gr", b"www.a.gr"] {
                        assert_eq!(v.lookup_match(sni), f.lookup_match(sni));
                    }
                }
            }
        }
    }
}
