//! Random and hostile input: never a panic, always linear.
mod common;
use common::*;
use std::time::Instant;

const CTS: &[&[u8]] = &[
    b"multipart/form-data; boundary=b",
    b"multipart/form-data; boundary=--",
    b"multipart/form-data",
    b"application/x-www-form-urlencoded",
    b"application/octet-stream",
    b"",
];

#[test]
fn random_bodies_never_panic_and_split_invariant() {
    let mut rng = Rng(42);
    let alphabet: &[u8] =
        b"-b\r\n=;\"'&%+3cC<?php:O0123456789 Content-Disposition:namefile\x00\xff";
    for round in 0..3000 {
        let n = rng.below(400);
        let body: Vec<u8> = (0..n)
            .map(|_| {
                if rng.below(4) == 0 {
                    rng.next() as u8
                } else {
                    alphabet[rng.below(alphabet.len())]
                }
            })
            .collect();
        let ct = CTS[round % CTS.len()];
        let whole = scan(ct, &body);
        let cut = rng.below(body.len() + 1);
        let (a, b) = body.split_at(cut);
        assert_eq!(scan_chunks(ct, &[a, b]), whole, "round {round}");
        assert!(whole.bytes == body.len() as u64);
    }
}

fn time(ct: &[u8], body: &[u8]) -> f64 {
    let t = Instant::now();
    let chunks: Vec<&[u8]> = body.chunks(8192).collect();
    let f = scan_chunks(ct, &chunks);
    assert_eq!(f.bytes, body.len() as u64);
    t.elapsed().as_secs_f64()
}

#[test]
fn hostile_shapes_are_linear() {
    // near-delimiters on every line, many tiny parts, endless headers,
    // %-escapes everywhere, marker prefixes repeated
    let mb = 4 << 20;
    let shapes: Vec<(&[u8], Vec<u8>)> = vec![
        (
            b"multipart/form-data; boundary=bbbbbbbbbbbbbbbbbbbb",
            b"\n--bbbbbbbbbbbbbbbbbbb".repeat(mb / 22),
        ),
        (
            b"multipart/form-data; boundary=b",
            b"--b\r\nContent-Disposition: form-data; name=a\r\n\r\nx\r\n".repeat(mb / 50),
        ),
        (b"multipart/form-data; boundary=b", {
            let mut v = b"--b\r\n".to_vec();
            v.extend(b" continued-header-line\r\n".repeat(mb / 24));
            v
        }),
        (
            b"application/x-www-form-urlencoded",
            b"%3C%3".repeat(mb / 5),
        ),
        (b"application/x-www-form-urlencoded", b"&".repeat(mb)),
        (b"text/plain", b"<?ph".repeat(mb / 4)),
        (b"text/plain", b"O:1".repeat(mb / 3)),
    ];
    for (ct, body) in &shapes {
        let secs = time(ct, body);
        // generous: a debug build on a shared runner; the point is no blow-up
        assert!(
            secs < 5.0,
            "{} took {secs:.2}s",
            String::from_utf8_lossy(ct)
        );
    }
}
