//! cfm-certs: the certificate index the cfm daemon's sslcollector dump
//! describes, read with the edge Lua's semantics (`sslcollector.lua` in CFM),
//! and laid out as a flat blob for nginx shared memory.
//!
//! Pure Rust, no dependency, no `unsafe`, no panic on any input: the
//! `ngx_cfm` module's shadow loader (`cfm_certs_shadow`) is its only user,
//! and `fuzz/` runs every entry point.

#![forbid(unsafe_code)]

pub mod blob;
pub mod claim;
pub mod index;
pub mod json;
pub mod manifest;
pub mod readers;

pub use blob::{encode, BlobError, BlobView};
pub use claim::ClaimWait;
pub use index::{lookup_order, normalize_name, BuildStats, Checked, Failed, Index, Pair, SNI_MAX};
pub use json::{parse_dump, Dump, Entry, Error, Limits};
pub use manifest::{parse_manifest, Manifest, MANIFEST_MAX};
pub use readers::{Busy, Readers};

/// What the loader does with one file: parse, index, encode.
pub fn load(input: &[u8], lim: Limits) -> Result<(Dump, Index, BuildStats, Vec<u8>), String> {
    let d = parse_dump(input, lim).map_err(|e| e.to_string())?;
    let (ix, st) = Index::build(&d);
    let blob = encode(&ix).map_err(|e| format!("{e:?}"))?;
    Ok((d, ix, st, blob))
}

/// Checks that the blob answers every name of the index as the index does
/// (and a miss as a miss). Returns the number of mismatches.
pub fn self_check(ix: &Index, blob: &[u8]) -> Result<usize, BlobError> {
    let v = BlobView::open(blob)?;
    let mut bad = 0usize;
    let mut probe = |sni: &[u8]| {
        let want = ix
            .lookup(sni)
            .map(|p| (p.cert_pem.as_bytes(), p.key_pem.as_bytes()));
        if v.lookup(sni) != want {
            bad += 1;
        }
    };
    for name in ix.exact.keys() {
        probe(name);
    }
    for name in ix.wild.keys() {
        let mut s = b"x.".to_vec();
        s.extend_from_slice(name);
        probe(&s);
        probe(name);
    }
    probe(b"cfm-certs-self-check.invalid");
    Ok(bad)
}
