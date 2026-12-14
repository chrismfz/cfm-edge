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
        .args(["-n", "-d", "post_max_size=64M", "-d", "upload_max_filesize=64M",
               "-d", "max_file_uploads=500", "-d", "max_input_vars=10000",
               "-d", "file_uploads=1", "-d", "display_errors=0", "-S", &format!("127.0.0.1:{port}"), "-t", dir])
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

type Seen = (BTreeMap<Vec<u8>, i64>, BTreeMap<Vec<u8>, i64>);

fn ask_php(php: &Php, ct: &[u8], body: &[u8]) -> Seen {
    let mut s = TcpStream::connect(("127.0.0.1", php.1)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!("POST /php_oracle.php HTTP/1.0\r\nHost: x\r\nContent-Length: {}\r\nContent-Type: ", body.len()).into_bytes();
    req.extend_from_slice(ct);
    req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).unwrap();
    let at = memfind(&resp, b"\r\n\r\n").expect("http response") + 4;
    let v: serde_json::Value = serde_json::from_slice(&resp[at..]).unwrap_or_else(|e| {
        panic!("php answered {:?}: {e}", String::from_utf8_lossy(&resp))
    });
    let map = |k: &str| -> BTreeMap<Vec<u8>, i64> {
        match &v[k] {
            serde_json::Value::Object(m) => m.iter().map(|(k, v)| (k.as_bytes().to_vec(), v.as_i64().unwrap())).collect(),
            _ => BTreeMap::new(), // json_encode of an empty array is []
        }
    };
    (map("post"), map("files"))
}

fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// What the scanner says PHP registers. Sizes only where they are knowable
/// from a single, bracket-free, valid-UTF-8 key: the rest is compared by key.
fn ours(ct: &[u8], body: &[u8]) -> Seen {
    let f = scan(ct, body);
    let (mut post, mut files) = (BTreeMap::new(), BTreeMap::new());
    for p in &f.parts {
        let Some(k) = p.php_key.clone() else { continue };
        let arr = cfm_body::php_is_array(&p.name);
        if p.file {
            let none = p.no_file;
            // no closing delimiter: PHP's UPLOAD_ERR_PARTIAL
            files.insert(k, if arr { -1 } else if none || p.open { -2 } else { p.size as i64 });
        } else {
            post.insert(k, if arr { -1 } else { p.size as i64 });
        }
    }
    (post, files)
}

// The keys json_encode may have rewritten (invalid UTF-8) are compared after
// the same substitution.
fn norm(m: BTreeMap<Vec<u8>, i64>) -> BTreeMap<String, i64> {
    m.into_iter().map(|(k, v)| (String::from_utf8_lossy(&k).into_owned(), v)).collect()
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
    // mutations of every case: a byte inserted, deleted or changed
    let seeds = v.len();
    let n: usize = std::env::var("CFM_BODY_PHP_N").ok().and_then(|n| n.parse().ok()).unwrap_or(2000);
    let seed: u64 = std::env::var("CFM_BODY_PHP_SEED").ok().and_then(|n| n.parse().ok()).unwrap_or(7);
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
                1 => { body.remove(at); }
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
    let mut bad = Vec::new();
    for (i, (ct, body)) in cases().iter().enumerate() {
        let (pp, pf) = ask_php(&php, ct, body);
        let (op, of) = ours(ct, body);
        let (pp, pf, op, of) = (norm(pp), norm(pf), norm(op), norm(of));
        if pp != op || pf != of {
            bad.push(format!("case {i} {:?}\n php  post={pp:?} files={pf:?}\n ours post={op:?} files={of:?}",
                             String::from_utf8_lossy(body)));
        }
    }
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases().len(), bad[..bad.len().min(8)].join("\n"));
}
