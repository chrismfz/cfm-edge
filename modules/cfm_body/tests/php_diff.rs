//! Differential test against PHP: the keys (and sizes) the scanner reports
//! must be the ones PHP registers in $_POST / $_FILES. `php -S` runs the same
//! rfc1867.c / php_variables.c as php-fpm.
//!
//! Runs only with CFM_BODY_PHP=1 (it needs a `php` binary); set, a missing
//! `php` FAILS the test, it never skips.
mod common;
use common::*;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Php(Child, u16);
impl Drop for Php {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> Php {
    let port = 20000 + (std::process::id() % 20000) as u16;
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let child = Command::new("php")
        .args([
            "-n",
            "-d",
            "post_max_size=64M",
            "-d",
            "upload_max_filesize=64M",
            "-d",
            "max_input_vars=10000",
            "-d",
            "file_uploads=1",
            "-d",
            "display_errors=0",
            "-S",
            &format!("127.0.0.1:{port}"),
            "-t",
            dir,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("CFM_BODY_PHP=1 but `php` does not run");
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Php(child, port);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("php -S did not listen on {port}");
}

type Seen = (
    BTreeMap<Vec<u8>, i64>,
    BTreeMap<Vec<u8>, i64>,
    BTreeMap<Vec<u8>, i64>,
);

fn ask_php(php: &Php, ct: &[u8], body: &[u8]) -> Seen {
    let mut s = TcpStream::connect(("127.0.0.1", php.1)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!(
        "POST /php_oracle.php HTTP/1.0\r\nHost: x\r\nContent-Length: {}\r\nContent-Type: ",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(ct);
    req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).unwrap();
    let at = memfind(&resp, b"\r\n\r\n").expect("http response") + 4;
    let v: serde_json::Value = serde_json::from_slice(&resp[at..])
        .unwrap_or_else(|e| panic!("php answered {:?}: {e}", String::from_utf8_lossy(&resp)));
    let map = |k: &str| -> BTreeMap<Vec<u8>, i64> {
        match &v[k] {
            serde_json::Value::Object(m) => m
                .iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_i64().unwrap()))
                .collect(),
            _ => BTreeMap::new(), // json_encode of an empty array is []
        }
    };
    (map("post"), map("files"), map("marked"))
}

fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// What the scanner says PHP registers. Sizes only where they are knowable
/// from a single, bracket-free, valid-UTF-8 key: the rest is compared by key.
fn ours(ct: &[u8], body: &[u8]) -> Seen {
    let f = scan(ct, body);
    let (mut post, mut files, mut marked) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for p in &f.parts {
        let Some(k) = p.php_key.clone() else { continue };
        if p.hits
            .iter()
            .chain(&p.name_hits)
            .any(|h| h.name() == "php_tag")
        {
            marked.insert(k.clone(), 1);
        }
        let arr = p.php_array;
        if p.file {
            let none = p.no_file;
            // no closing delimiter: PHP's UPLOAD_ERR_PARTIAL
            files.insert(
                k,
                if arr {
                    -1
                } else if none || p.open {
                    -2
                } else {
                    p.size as i64
                },
            );
        } else {
            post.insert(k, if arr { -1 } else { p.size as i64 });
        }
    }
    (post, files, marked)
}

// The keys json_encode may have rewritten (invalid UTF-8) are compared after
// the same substitution.
fn norm(m: BTreeMap<Vec<u8>, i64>) -> BTreeMap<String, i64> {
    m.into_iter()
        .map(|(k, v)| {
            let k = String::from_utf8_lossy(&k).into_owned();
            // a long key reads as its length and its ends
            let k = if k.chars().count() > 48 {
                let c: Vec<char> = k.chars().collect();
                format!(
                    "{}…({})…{}",
                    c[..16].iter().collect::<String>(),
                    c.len(),
                    c[c.len() - 16..].iter().collect::<String>()
                )
            } else {
                k
            };
            (k, v)
        })
        .collect()
}

const EVIL: &[u8] = b"<?php system($_GET[1]); ?>";

fn cd(name: &str) -> Vec<u8> {
    format!("Content-Disposition: form-data; name=\"{name}\"\r\n").into_bytes()
}

/// Shapes the review found the scanner reading differently from PHP: lines
/// around PHP's 5120-byte buffer, long and many headers, more files than
/// max_file_uploads, Content-Type and boundary variants.
fn long_cases() -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = b"multipart/form-data; boundary=b".to_vec();
    let evil_part = |name: &str| {
        let mut v = b"--b\r\n".to_vec();
        v.extend(cd(name));
        v.extend_from_slice(b"\r\n");
        v.extend_from_slice(EVIL);
        v.extend_from_slice(b"\r\n--b--\r\n");
        v
    };
    let mut out = Vec::new();
    // a preamble line around 5120 bytes, then a delimiter with no LF before it
    for n in [5117, 5118, 5119, 5120, 5121, 10238, 10240, 10241] {
        let mut v = vec![b'x'; n];
        v.extend(evil_part("evil"));
        out.push((b.clone(), v));
    }
    // a Content-Disposition line padded around 5120 bytes
    for n in [5114, 5115, 5116, 5117, 5118, 5119, 5120] {
        let mut v = b"--b\r\nContent-Disposition: form-data; name=\"a\"".to_vec();
        while v.len() - 5 < n {
            v.push(b' ');
        }
        v.extend_from_slice(b"\r\n");
        v.extend_from_slice(EVIL);
        v.extend_from_slice(b"\r\n\r\nx\r\n--b--\r\n");
        out.push((b.clone(), v));
    }
    // 70 headers, and 9000 bytes of one, before the Content-Disposition
    let mut v = b"--b\r\n".to_vec();
    for i in 0..70 {
        v.extend(format!("X-H{i}: y\r\n").into_bytes());
    }
    v.extend(cd("evil"));
    v.extend_from_slice(b"\r\n");
    v.extend_from_slice(EVIL);
    v.extend_from_slice(b"\r\n--b--");
    out.push((b.clone(), v));
    let mut v = b"--b\r\n".to_vec();
    for _ in 0..3 {
        v.extend_from_slice(b"X-Pad: ");
        v.extend(vec![b'p'; 3000]);
        v.extend_from_slice(b"\r\n");
    }
    v.extend(cd("evil"));
    v.extend_from_slice(b"\r\n");
    v.extend_from_slice(EVIL);
    v.extend_from_slice(b"\r\n--b--");
    out.push((b.clone(), v));
    // more files than max_file_uploads (20); the skipped one's content holds a
    // 5120-byte line and then a delimiter
    for files in [19, 20, 21] {
        let mut v = Vec::new();
        for i in 0..files {
            v.extend(format!("--b\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"f{i}.txt\"\r\n\r\naaa\r\n").into_bytes());
        }
        v.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"last\"; filename=\"l.png\"\r\n\r\n\x89PNG");
        v.extend(vec![b'z'; 5116]);
        v.extend(evil_part("evil"));
        out.push((b.clone(), v));
    }
    // Content-Type and boundary variants
    for ct in [
        &b"multipart/form-data,boundary=b"[..],
        b"multipart/form-data; BOUNDARY=fake; boundary=b",
        b"multipart/form-data\tboundary=b",
        b"Multipart/Form-Data; boundary=b",
        b"multipart/form-data; boundary=\"b\"",
        b"multipart/form-data;boundary=b;x=y",
        b" multipart/form-data; boundary=b",
    ] {
        out.push((ct.to_vec(), evil_part("evil")));
    }
    let mut v = b"\x89PNG--\r\n".to_vec();
    v.extend(cd("evil"));
    v.extend_from_slice(b"\r\n");
    v.extend_from_slice(EVIL);
    v.extend_from_slice(b"\r\n----");
    out.push((b"multipart/form-data; boundary=".to_vec(), v[6..].to_vec()));
    out.push((
        b"multipart/form-data; boundary=\"\"".to_vec(),
        v[6..].to_vec(),
    ));
    for n in [5116, 6000] {
        let long = "q".repeat(n);
        let mut v = format!("--{long}\r\n").into_bytes();
        v.extend(cd("evil"));
        v.extend_from_slice(b"\r\n");
        v.extend_from_slice(EVIL);
        v.extend(format!("\r\n--{long}--").into_bytes());
        out.push((
            format!("multipart/form-data; boundary={long}").into_bytes(),
            v,
        ));
    }
    // urlencoded: a key holding the marker, a Content-Type with a comma
    out.push((
        b"application/x-www-form-urlencoded".to_vec(),
        b"x<?php system(1);//=1&a=2".to_vec(),
    ));
    out.push((
        b"application/x-www-form-urlencoded,x".to_vec(),
        b"a=%3c%3fphp+sys%74em(1)".to_vec(),
    ));
    out.push((
        b"application/x-www-form-urlencoded".to_vec(),
        b"a=%3c%3fphp+sys%74em(1)&%3c%3fphp=1".to_vec(),
    ));
    out
}

fn cases() -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = b"multipart/form-data; boundary=b".to_vec();
    let mut v: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (MP.to_vec(), mp_body(&[
            ("title", None, None, b"hello"),
            ("a.b c", None, None, b"x\r\ny"),
            ("up", Some("C:\\x\\shell.php"), Some("image/jpeg"), b"<?php system($_GET[1]); ?>"),
            ("empty", Some(""), None, b""),
            ("arr[]", None, None, b"1"),
            ("br[x", None, None, b"22"),
        ])),
        (b.clone(), b"--b\nContent-Disposition: form-data; name=\"a\"\n\nxy\n--b\nContent-Disposition: form-data; name=c\n\nz\n--b--\n".to_vec()),
        (b.clone(), b"junk\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n-y\n--\r\nz\r\n--b--".to_vec()),
        (b.clone(), b"--b\r\nContent-Disposition: form-data;\r\n name=\"cont\"\r\n\r\nq\r\n--b--".to_vec()),
        (b.clone(), b"--b\r\nContent-Disposition: form-data; name=\"open\"\r\n\r\nabc\r\n--".to_vec()),
        (b.clone(), b"--b\r\nContent-Disposition: form-data; name='sq'; filename='../a.txt'\r\n\r\nqq\r\n--b--".to_vec()),
        (b.clone(), b"--b\r\nContent-Disposition: form-data; filename=\"nameless.txt\"\r\n\r\nqq\r\n--b--".to_vec()),
        (b.clone(), b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--bXYZ\r\nContent-Disposition: form-data; name=\"y\"\r\n\r\n2\r\n--b--\r\nContent-Disposition: form-data; name=\"after\"\r\n\r\n3\r\n--b--".to_vec()),
        (b"application/x-www-form-urlencoded".to_vec(), b"a=1&code=%3C%3Fph%70+sys%74em(1)&x&=nameless&p%5B%5D=%zz%4&+.lead=1&a%00b=2&dot.ted=3".to_vec()),
    ];
    v.extend(long_cases());
    // mutations of every case: a byte inserted, deleted or changed
    let seeds = v.len();
    let n: usize = std::env::var("CFM_BODY_PHP_N")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(2000);
    let seed: u64 = std::env::var("CFM_BODY_PHP_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(7);
    let mut rng = Rng(seed);
    for i in 0..n {
        let (ct, base) = v[i % seeds].clone();
        let mut body = base;
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(body.len());
            let alpha = b"\r\n-;=\"' b[].:\\\0%&+aN";
            let c = alpha[rng.below(alpha.len())];
            match rng.below(3) {
                0 => body.insert(at, c),
                1 => {
                    body.remove(at);
                }
                _ => body[at] = c,
            }
        }
        v.push((ct, body));
    }
    v
}

#[test]
fn keys_and_sizes_match_php() {
    if std::env::var("CFM_BODY_PHP").as_deref() != Ok("1") {
        eprintln!("php_diff: set CFM_BODY_PHP=1 to run against php -S");
        return;
    }
    let php = start();
    let cases = cases();
    let mut bad = Vec::new();
    for (i, (ct, body)) in cases.iter().enumerate() {
        let (pp, pf, pm) = ask_php(&php, ct, body);
        let (op, of, om) = ours(ct, body);
        let (pp, pf, pm, op, of, om) = (norm(pp), norm(pf), norm(pm), norm(op), norm(of), norm(om));
        // the keys and sizes must be PHP's; every key PHP sees "<?php" in must
        // be one the scanner found it in (finding more is allowed)
        let hidden: Vec<&String> = pm.keys().filter(|k| !om.contains_key(*k)).collect();
        // PHP 8.3 with the 2024 fix refuses a boundary over 5116 bytes (older
        // ones read it): there the scanner reading more is fine
        let refused = cfm_body::boundary_of(ct).is_some_and(|b| b.len() > 5116);
        if (!refused && (pp != op || pf != of)) || !hidden.is_empty() {
            let shown = String::from_utf8_lossy(&body[..body.len().min(600)]).into_owned();
            bad.push(format!("case {i} ct={:?} len={} {shown:?}\n php  post={pp:?} files={pf:?} marked={pm:?}\n ours post={op:?} files={of:?} marked={om:?}",
                             String::from_utf8_lossy(ct), body.len()));
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        cases.len(),
        bad[..bad.len().min(8)].join("\n")
    );
}
