//! cargo run --example encode < dump.json > dump.blob: the blob
//! `cfm_certs` writes for a dump (the edge's own encoding, which the CFM
//! daemon's blob must equal). Writes the test fixtures; refuses a dump the
//! reader refuses.
use std::io::{Read, Write};

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("read stdin");
    let (_, _, st, blob) = cfm_certs::load(&input, cfm_certs::Limits::default()).expect("load");
    eprintln!("ok={} fail={} bytes={}", st.ok, st.fail, blob.len());
    std::io::stdout().write_all(&blob).expect("write stdout");
}
