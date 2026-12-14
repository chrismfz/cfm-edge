use std::time::Instant;
fn main() {
    let n = cfm_body::markers::Needles::new();
    let mut text = Vec::new();
    while text.len() < 1 << 20 {
        text.extend_from_slice(
            b"Lorem ipsum dolor sit amet, <p>consectetur</p> adipiscing elit 0123456789\r\n",
        );
    }
    let mut mp =
        b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n".to_vec();
    mp.extend_from_slice(&text);
    mp.extend_from_slice(b"\r\n--b--\r\n");
    let mut jpg = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n\r\n\xff\xd8\xff".to_vec();
    jpg.extend_from_slice(&text);
    jpg.extend_from_slice(b"\r\n--b--\r\n");
    let ue: Vec<u8> = text
        .iter()
        .map(|&c| {
            if c == b' ' {
                b'+'
            } else if c == b'<' {
                b'%'
            } else {
                c
            }
        })
        .collect();
    let mut ue_val = b"a=".to_vec();
    ue_val.extend_from_slice(&ue);
    let mut zip =
        b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.zip\"\r\n\r\nPK\x03\x04"
            .to_vec();
    zip.extend_from_slice(&text);
    zip.extend_from_slice(b"\r\n--b--\r\n");
    for (name, ct, body) in [
        ("mp text 1MB", &b"multipart/form-data; boundary=b"[..], &mp),
        ("mp jpeg 1MB", &b"multipart/form-data; boundary=b"[..], &jpg),
        (
            "mp zip 1MB (not scanned)",
            &b"multipart/form-data; boundary=b"[..],
            &zip,
        ),
        (
            "urlencoded 1MB value",
            &b"application/x-www-form-urlencoded"[..],
            &ue_val,
        ),
        (
            "urlencoded 1MB name (worst case)",
            &b"application/x-www-form-urlencoded"[..],
            &ue,
        ),
    ] {
        let t = Instant::now();
        let k = 50;
        for _ in 0..k {
            let mut s = cfm_body::Scanner::new(&n, ct, Default::default(), Default::default());
            for c in body.chunks(8192) {
                s.feed(c);
            }
            std::hint::black_box(s.finish());
        }
        println!(
            "{name}: {:.2} ms",
            t.elapsed().as_secs_f64() * 1000.0 / k as f64
        );
    }
}
