//! The blob CFM's Go writes (phase 3c, ROADMAP §4) must be the blob this
//! crate writes from the same dump, byte for byte. `fixtures/blob_parity.json`
//! holds every rule the Go writer has to reproduce (normalised names, the
//! last entry winning, the shape check, shared pairs, escapes, U+FFFD, empty
//! names) and `fixtures/blob_parity.blob` is what `encode` writes for it.
//! CFM keeps a verbatim copy of both and checks its writer against them; a
//! change to the encoder that changes these bytes is a change of the format
//! Go writes, so it fails here first.
//!
//! Regenerate (only for a deliberate format change, together with CFM's
//! copy): `CFM_CERTS_UPDATE_GOLDEN=1 cargo test --test blob_parity`.

use cfm_certs::{load, self_check, BlobView, Limits};

const JSON: &[u8] = include_bytes!("fixtures/blob_parity.json");
const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/blob_parity.blob");

#[test]
fn encoder_writes_the_golden_bytes() {
    let (d, ix, st, blob) = load(JSON, Limits::default()).expect("fixture loads");
    if std::env::var_os("CFM_CERTS_UPDATE_GOLDEN").is_some() {
        std::fs::write(GOLDEN, &blob).unwrap();
    }
    let golden = std::fs::read(GOLDEN).expect("golden blob");
    assert_eq!(blob, golden, "encode no longer writes the golden blob");

    // what the fixture is meant to hold, so an edit of it cannot silently
    // drop a rule
    assert!(d.complete);
    assert_eq!(d.version, "v-blob-parity-1");
    assert_eq!((st.ok, st.fail), (19, 6));
    assert_eq!(ix.exact.len(), 13);
    assert_eq!(ix.wild.len(), 3);
    assert_eq!(self_check(&ix, &golden), Ok(0));
    let v = BlobView::open(&golden).unwrap();
    let pem = |s: &[u8]| v.lookup(s).map(|(c, _)| String::from_utf8_lossy(c).into_owned());
    let tag = |s: &[u8]| pem(s).map(|c| c.lines().nth(1).unwrap_or("").to_string());
    assert_eq!(tag(b"dup.test").as_deref(), Some("E"));
    assert_eq!(tag(b"mixed.case.gr").as_deref(), Some("B"));
    assert_eq!(tag(b"spaced.gr").as_deref(), Some("C"));
    assert_eq!(tag("ÜNÏ.gr".as_bytes()).as_deref(), Some("C"));
    assert_eq!(tag(b"x.example.com").as_deref(), Some("A"));
    assert_eq!(tag(b"az.zone.test").as_deref(), Some("A"));
    assert_eq!(tag(b"vt.test").as_deref(), Some("A"));
    assert_eq!(tag(b"a.shop.example.com").as_deref(), Some("S"));
    assert_eq!(tag(b"nocert.test"), None);
    assert_eq!(tag(b"nokey.test"), None);
    assert_eq!(tag(b"emptykey.test"), None);
    assert!(pem(b"esc.test").unwrap().contains("esc \"q\" \\b / é \u{fffd}\u{fffd} tab\there"));
    // the pairs are stored once: A, B, C, E, R, EC, ESC, W, S (D and W2 lost
    // to a later entry)
    assert_eq!(v.n_pairs(), 9);
}

/// The manifest CFM's writer makes for the golden dump (its device, inode
/// and time fixed): this reader takes it, with the counts the dump gives.
/// CFM's test writes the same text from the same files.
#[test]
fn reads_the_golden_manifest() {
    let text = include_bytes!("fixtures/blob_parity.manifest");
    let m = cfm_certs::parse_manifest(text).expect("the golden manifest parses");
    let (_, _, st, _) = load(JSON, Limits::default()).unwrap();
    let golden = std::fs::read(GOLDEN).unwrap();
    assert_eq!(m.version, b"v-blob-parity-1");
    assert!(m.complete);
    assert_eq!((m.ok, m.fail), (st.ok as u64, st.fail as u64));
    assert_eq!((m.json_dev, m.json_ino, m.made), (2049, 131, 1766170000));
    assert_eq!(m.json_size, JSON.len() as u64);
    assert_eq!(m.blob.map(|(s, _)| s), Some(golden.len() as u64));
}

// fixtures/blob_clean.{json,blob}: a dump with no refused entry and the blob
// `encode` writes for it (`cargo run --example encode`), for the edge's
// Test::Nginx cases of a daemon's blob that a load takes whole (a dump with
// refused entries is parsed instead, for keep_old). Not part of the format
// CFM pins; it only has to stay this crate's own encoding.
#[test]
fn clean_fixture_is_its_encoding() {
    let json = include_bytes!("fixtures/blob_clean.json");
    let blob = include_bytes!("fixtures/blob_clean.blob");
    let (d, ix, st, mine) = load(json, Limits::default()).expect("fixture loads");
    assert!(d.complete);
    assert_eq!(d.version, "v-blob-clean-1");
    assert_eq!((st.ok, st.fail), (14, 0));
    assert_eq!((ix.exact.len(), ix.wild.len()), (12, 2));
    assert_eq!(mine.as_slice(), blob.as_slice());
}

// fixtures/blob_real.{json,blob}: one REAL pair (a self-signed test
// certificate made for this fixture, P-256, valid to 2126; its key is a test
// key and protects nothing), for the edge's parse=on cases on the blob path,
// which need a pair OpenSSL parses. Its own encoding, like blob_clean.
#[test]
fn real_fixture_is_its_encoding() {
    let json = include_bytes!("fixtures/blob_real.json");
    let blob = include_bytes!("fixtures/blob_real.blob");
    let (d, ix, st, mine) = load(json, Limits::default()).expect("fixture loads");
    assert!(d.complete);
    assert_eq!(d.version, "v-blob-real-1");
    assert_eq!((st.ok, st.fail), (1, 0));
    assert_eq!((ix.exact.len(), ix.wild.len()), (1, 0));
    assert_eq!(mine.as_slice(), blob.as_slice());
}
