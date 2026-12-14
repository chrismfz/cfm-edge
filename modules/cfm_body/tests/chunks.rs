//! The facts never depend on where the body was cut into chunks.
mod common;
use common::*;

fn corpus() -> Vec<(&'static [u8], Vec<u8>)> {
    let mut big = vec![b'x'; 33000];
    big.extend_from_slice(b"\r\n--b");
    big.extend_from_slice(b"<?php eval(");
    vec![
        (MP, mp_body(&[
            ("title", None, None, b"he\rllo\r\n-\r\n--"),
            ("up", Some("a.jpg"), Some("image/jpeg"), b"\xff\xd8\xff<?php system("),
            ("z", Some("b.zip"), None, b"PK\x03\x04 O:3:\"abc\""),
            ("t", Some("c.txt"), None, &big),
        ])),
        (b"multipart/form-data; boundary=b",
         b"pre\n--b\nContent-Disposition: form-data; name=\"a\"\n\n\r\r\n\n--\n--b\r\nContent-Disposition: form-data;\r\n\tname=a\r\n\r\nunion select\r\n--b".to_vec()),
        (b"multipart/form-data; boundary=b",
         b"--b\r\nContent-Disposition: form-data; name=\"u]\"; filename=\"a\"\r\n\r\nx\r\n--bQ\r\n--b\r\nContent-Disposition: form-data; name=\"e\"; filename=\"\"\r\n\r\n--b\r\nX: y\r\n\r\nz\r\n--b\r\nContent-Disposition: form-data; nme=1\r\n\r\n<?php eval(\r\n--b--".to_vec()),
        (b"multipart/form-data; boundary=b",
         b"--b\r\nContent-Disposition: form-data; name=a\r\n\r\nabc\r\n-".to_vec()),
        (b"multipart/form-data; boundary=b",
         b"--b\r\nContent-Disposition: form-data; name=a\r\n]\r\n--b--".to_vec()),
        (b"application/x-www-form-urlencoded",
         b"a=%3C%3fphp&b=sys%74em(&c=%&d=%4&e=%41+%%41&f=${jndi:x}&g=O%3A1%3A%22x%22&&h".to_vec()),
        (b"application/json", br#"{"a":"\u003c\u003fphp","b":"gopher://"}"#.to_vec()),
    ]
}

#[test]
fn every_split_point_gives_the_same_facts() {
    for (ct, body) in corpus() {
        let whole = scan(ct, &body);
        // every cut on the small bodies; on the big one every 7th byte and every
        // byte around each delimiter and the window
        let near = |c: usize| {
            body.len() < 4096
                || c % 7 == 0
                || (32760..32780).contains(&c)
                || body[c.saturating_sub(40)..(c + 40).min(body.len())].contains(&b'\n')
        };
        for cut in (0..=body.len()).filter(|&c| near(c)) {
            let (a, b) = body.split_at(cut);
            assert_eq!(scan_chunks(ct, &[a, b]), whole, "cut at {cut}");
        }
    }
}

#[test]
fn byte_at_a_time_and_random_splits() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for (ct, body) in corpus() {
        let whole = scan(ct, &body);
        let bytes: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(scan_chunks(ct, &bytes), whole);
        for _ in 0..200 {
            let mut chunks = Vec::new();
            let mut i = 0;
            while i < body.len() {
                let n = 1 + rng.below(64);
                let e = (i + n).min(body.len());
                chunks.push(&body[i..e]);
                i = e;
            }
            assert_eq!(scan_chunks(ct, &chunks), whole);
        }
    }
}
