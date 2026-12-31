//! The sites that offer HTTP/3, on any bytes: a file (its checksum put right) is answered from, and a host is on the
//! list only as a line of it, or below one with a `*.`.
#![no_main]
use cfm_cache::{normal_host, Hosts};
use libfuzzer_sys::fuzz_target;

fn sum(_: &[u8]) -> Option<[u8; 32]> {
    Some([0xab; 32])
}

fuzz_target!(|d: &[u8]| {
    let _ = Hosts::open(d, sum);
    // rows, with an end that fits
    let rows: Vec<&[u8]> = d.split(|&c| c == b'\n').collect();
    let head = [&b"CFMHTTP31 1 2 "[..], "ab".repeat(32).as_bytes(), b"\n"].concat();
    let end = format!("\nend {}\n", rows.len());
    let x = Hosts::open(&[&head[..], d, end.as_bytes()].concat(), sum).expect("a whole file");
    let [_, wild, left_out] = x.counts();
    let named = rows.iter().filter(|r| r.starts_with(b"h ")).count();
    assert!(wild <= named && left_out >= rows.len() - named);
    for host in d.split(|&c| c == b' ' || c == b'\n' || c == b'*') {
        if !x.has(host) {
            continue;
        }
        let host = normal_host(host);
        assert!(rows.iter().any(|r| match r.strip_prefix(b"h ") {
            Some([b'*', end @ ..]) => end.first() == Some(&b'.') && host.ends_with(end),
            Some(name) => name == host,
            None => false,
        }));
    }
});
