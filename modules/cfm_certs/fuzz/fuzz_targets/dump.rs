//! The loader's whole path on any bytes: parse, index, encode, check. The
//! input is a dump, then optionally 0xff and SNIs one per line, each looked
//! up in the index and in the blob: both must give the same pair.
//! Never a panic; a dump that parses must encode and pass the self-check.
#![no_main]
use cfm_certs::{encode, parse_dump, self_check, BlobView, Index, Limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (json, snis) = match data.iter().position(|&b| b == 0xff) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    // small limits too, so their edges are reached
    let small = Limits { max_input: 1 << 16, max_entries: 16, max_string: 256, max_depth: 6 };
    let _ = parse_dump(json, small);
    let Ok(d) = parse_dump(json, Limits::default()) else { return };
    let (ix, st) = Index::build(&d);
    assert_eq!(st.ok + st.fail, d.exact.len() + d.wild.len());
    let blob = encode(&ix).expect("an index under 4 GiB encodes");
    assert_eq!(self_check(&ix, &blob), Ok(0));
    let v = BlobView::open(&blob).expect("a fresh blob opens");
    assert_eq!(v.n_exact(), ix.exact.len());
    assert_eq!(v.n_wild(), ix.wild.len());
    assert_eq!(v.version(), ix.version.as_bytes());
    for sni in snis.split(|&b| b == b'\n') {
        let want = ix.lookup(sni).map(|p| (p.cert_pem.as_bytes(), p.key_pem.as_bytes()));
        assert_eq!(v.lookup(sni), want);
    }
});
