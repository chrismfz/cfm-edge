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

const ALL_FILES: u32 = cfm_body::Limits::ALL_FILES;

struct Php(Child, u16);
impl Drop for Php {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `php -S` with those limits; `n` keeps the ports of one run apart.
fn start(n: u32, max_filesize: &str, max_uploads: &str) -> Php {
    let port = 20000 + ((std::process::id() * 8 + n) % 20000) as u16;
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let child = Command::new("php")
        .args([
            "-n",
            "-d",
            "post_max_size=64M",
            "-d",
            &format!("upload_max_filesize={max_filesize}"),
            "-d",
            &format!("max_file_uploads={max_uploads}"),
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

/// `scan`, the parts' names not cut: PHP's keys are compared whole.
fn scan_whole_names(ct: &[u8], body: &[u8]) -> cfm_body::Facts {
    scan_uploads(ct, body, 20)
}

fn scan_uploads(ct: &[u8], body: &[u8], uploads: u32) -> cfm_body::Facts {
    let limits = cfm_body::Limits {
        max_name: 1 << 20,
        php_max_file_uploads: uploads,
        ..Default::default()
    };
    let mut s = cfm_body::Scanner::new(needles(), ct, limits, Default::default());
    s.feed(body);
    s.finish()
}

/// What the scanner says PHP registers. Sizes only where they are knowable
/// from a single, bracket-free, valid-UTF-8 key: the rest is compared by key.
fn ours(ct: &[u8], body: &[u8]) -> Seen {
    seen(&scan_whole_names(ct, body))
}

fn seen(f: &cfm_body::Facts) -> Seen {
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

/// Every part (file, key, size) the scanner reports, the key as `norm` has it.
fn all_parts(f: &cfm_body::Facts) -> Vec<(bool, String, i64)> {
    let mut out = Vec::new();
    for p in &f.parts {
        let Some(k) = p.php_key.clone() else { continue };
        let n = if p.php_array { -1 } else { p.size as i64 };
        let k = norm(BTreeMap::from([(k, n)])).into_iter().next().unwrap().0;
        out.push((p.file, k, n));
    }
    out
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

/// MAX_FILE_SIZE cancels a file in the middle, and PHP looks for the next part
/// from there: parts glued to the file's bytes at, around and past every offset
/// PHP can resume from.
fn cut_cases() -> Vec<(Vec<u8>, Vec<u8>)> {
    let ct = b"multipart/form-data; boundary=b".to_vec();
    let field = |n: &str, v: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\n{v}\r\n").into_bytes()
    };
    let big = |n: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"{n}\"; filename=\"{n}.bin\"\r\n\r\n")
            .into_bytes()
    };
    let hidden: &[&[u8]] = &[
        b"--b\r\nContent-Disposition: form-data; name=\"hid\"; filename=\"s.php\"\r\n\r\n<?php system($_GET[1]);",
        b"--b\nContent-Disposition: form-data; name=\"hid\"\n\n<?php 1;",
        // no blank line: the next part's header lines are this one's
        b"--b\r\nContent-Disposition: form-data; name=\"hid\"; filename=\"s.php\"",
        b"--b\r\nX: y\r\n\r\nno disposition",
        b"--b\r\nContent-Disposition: form-data; name=\"hid\"; filename=\"\"\r\n\r\nq",
        b"--b\r\nContent-Disposition: form-data\r\n\r\ngarbled",
        b"--b\0zz\r\nContent-Disposition: form-data; name=\"hid\"\r\n\r\nv",
    ];
    let mut out = Vec::new();
    let mut push = |mfs: &str, name: &str, fill: &[u8], at: usize, h: &[u8]| {
        let mut v = field(name, mfs);
        v.extend(big("big"));
        let mut c: Vec<u8> = fill.iter().copied().cycle().take(at).collect();
        c.extend_from_slice(h);
        v.extend(c);
        v.extend_from_slice(b"\r\n");
        v.extend(big("next"));
        v.extend_from_slice(b"<?php 2;\r\n");
        v.extend(field("tail", "x"));
        v.extend_from_slice(b"--b--\r\n");
        out.push((ct.clone(), v));
    };
    for h in hidden {
        for at in [
            5118, 5119, 5120, 10237, 10238, 10239, 10240, 15357, 15358, 20478,
        ] {
            push("1000", "MAX_FILE_SIZE", b"x", at, h);
        }
    }
    // what the number is, and where it moves the point (read n + 1)
    for (mfs, at) in [
        ("0", 10238),
        ("", 10238),
        ("-1", 10238),
        (" +5118", 10238),
        ("5119", 10238),
        ("5119", 15357),
        ("5120junk", 15357),
        ("0000000000000000000000010238", 20476),
        ("99999999999999999999999", 10238),
        ("0x10", 10238),
        ("1e9", 10238),
    ] {
        push(mfs, "MAX_FILE_SIZE", b"x", at, hidden[0]);
        push(mfs, "max_file_size", b"x", at, hidden[0]);
    }
    push("1", "MAX_FILE_SIZE ", b"x", 10238, hidden[0]);
    // the start of a delimiter at the end of PHP's buffer moves the reads
    for fill in [
        &b"\r\n--x"[..],
        b"\n",
        b"\r",
        b"\r\n",
        b"\n-",
        b"xxxxxxxxxxx\r\n--",
    ] {
        for at in 10216..10242 {
            push("1000", "MAX_FILE_SIZE", fill, at, hidden[0]);
        }
    }
    // the longest boundary whose cuts are modelled, and the start of it at the
    // end of PHP's buffer
    let long = "q".repeat(5114);
    let long_ct = format!("multipart/form-data; boundary={long}").into_bytes();
    let mut longs = Vec::new();
    for at in [10236usize, 10237, 10238, 10239] {
        for edge in ["", "\r\n--qq", "\n--qqq"] {
            let mut c = vec![b'x'; 5120 - edge.len()];
            c.extend_from_slice(edge.as_bytes());
            c.resize(at, b'x');
            let b = [
                format!("--{long}\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n9\r\n--{long}\r\nContent-Disposition: form-data; name=\"big\"; filename=\"b\"\r\n\r\n").as_bytes(),
                &c,
                format!("--{long}\r\nContent-Disposition: form-data; name=\"hid\"; filename=\"s.php\"\r\n\r\n<?php 1;\r\n--{long}--\r\n").as_bytes(),
            ]
            .concat();
            longs.push((long_ct.clone(), b));
        }
    }
    // twice: a second cut file after the readings met again, a cut in the
    // hidden part itself, and a hidden MAX_FILE_SIZE
    for limit in ["10", "0", "6000"] {
        for at in [10238, 15357] {
            let mut v = field("MAX_FILE_SIZE", "1000");
            v.extend(big("one"));
            v.extend(vec![b'x'; 10238]);
            v.extend(field("MAX_FILE_SIZE", limit));
            v.extend(big("two"));
            v.extend(vec![b'y'; at]);
            v.extend_from_slice(hidden[0]);
            v.extend_from_slice(b"\r\n--b--\r\n");
            out.push((ct.clone(), v));
            let mut v = field("MAX_FILE_SIZE", "1000");
            v.extend(big("one"));
            v.extend(vec![b'x'; 10238]);
            v.extend(big("two"));
            v.extend(vec![b'y'; at]);
            v.extend_from_slice(hidden[0]);
            v.extend_from_slice(b"\r\n--b--\r\n");
            out.push((ct.clone(), v));
        }
    }
    out.extend(longs);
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
    v.extend(cut_cases());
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
    let php = start(0, "64M", "20");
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
        // a file MAX_FILE_SIZE cancels is still reported whole, next to what PHP
        // reads instead: there every part of PHP's must be one of ours
        let limited = scan(ct, body)
            .parts
            .iter()
            .any(|p| !p.file && p.name.eq_ignore_ascii_case(b"max_file_size"));
        let differs = if limited {
            let all = all_parts(&scan_whole_names(ct, body));
            pp.iter()
                .any(|(k, n)| !all.contains(&(false, k.clone(), *n)))
                || pf.iter().any(|(k, n)| {
                    !all.iter()
                        .any(|(f, o, m)| *f && o == k && (*n == -2 || m == n))
                })
        } else {
            pp != op || pf != of
        };
        if (!refused && differs) || !hidden.is_empty() {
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

/// Files over PHP's own limits, and what a sender puts at the point PHP reads
/// on from inside one: glued parts, whole or not, and parts after them that are
/// others to PHP than to a reader who took the file whole.
fn over_limit_cases() -> Vec<(Vec<u8>, Vec<u8>)> {
    let ct = b"multipart/form-data; boundary=b".to_vec();
    let file = |n: &str, f: &str, c: &[u8]| {
        let head = format!("--b\r\nContent-Disposition: form-data; name=\"{n}\"; filename=\"{f}\"\r\nContent-Type: image/jpeg\r\n\r\n");
        [head.as_bytes(), c, b"\r\n"].concat()
    };
    let shell = file("up", "shell.php", EVIL);
    let glued: &[&[u8]] = &[
        b"",
        b"--b",
        b"--b\r",
        b"--b\n",
        b"--b--\r\n",
        b"--bX\r\n",
        b"--b\0zz\nContent-Disposition: form-data; name=\"q\"\nX: y",
        b"--b\nContent-Disposition: form-data; name=\"q\"\nX: y",
        b"--b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\nX: y",
        b"--b\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\n\n<? system('id'); ?>",
        b"--b\nX: y\n\n",
    ];
    let after: &[Vec<u8>] = &[
        Vec::new(),
        file("x[", "y.txt", b"hi"),
        file("doc", "a.zip", b"PK\x03\x04<?php system($_GET[1]); ?>"),
        b"--b\r\nContent-Disposition: form-data\r\n\r\nhi\r\n".to_vec(),
        b"--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n<?php 1;\r\n".to_vec(),
    ];
    let mut out = Vec::new();
    // 0: a file PHP skips is searched from its first byte, in lines of at most
    // 5120; a cancelled one from there: 5119 bytes a read, one read more
    for at in [0, 600, 5119, 5120, 10237, 10238, 10239, 10240, 15357, 15360] {
        for g in glued {
            for a in after {
                let mut big = b"\xff\xd8\xff\xe0".to_vec();
                big.resize(at.max(4), b'x');
                big.truncate(at);
                big.extend_from_slice(g);
                let small = file("one", "1.gif", b"GIF89a");
                let b = [
                    &small,
                    &file("big", "a.jpg", &big),
                    a,
                    &shell,
                    &b"--b--\r\n"[..],
                ]
                .concat();
                out.push((ct.clone(), b));
            }
        }
    }
    out
}

#[test]
fn every_file_a_php_with_a_high_limit_stores_is_read() {
    // max_file_uploads is a directory's to raise: no number of files read here
    // covers every host's, so none is skipped by its number
    if std::env::var("CFM_BODY_PHP").as_deref() != Ok("1") {
        eprintln!("php_diff: set CFM_BODY_PHP=1 to run against php -S");
        return;
    }
    let php = start(6, "64M", "2000");
    let ct = b"multipart/form-data; boundary=b";
    for before in [999, 1000, 1001, 1500] {
        let mut b = Vec::new();
        for i in 0..before {
            b.extend(format!("--b\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"f{i}.txt\"\r\n\r\naaa\r\n").into_bytes());
        }
        b.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\nContent-Type: image/gif\r\n\r\nGIF89a");
        b.extend_from_slice(EVIL);
        b.extend_from_slice(b"\r\n--b--\r\n");
        let (_, files, marked) = ask_php(&php, ct, &b);
        assert_eq!(files.len(), before + 1, "PHP stores them all");
        assert_eq!(marked.len(), 1);
        let f = scan_uploads(ct, &b, ALL_FILES);
        let up = f.parts.iter().find(|p| p.name == b"up").unwrap();
        assert_eq!(up.size as i64, files[&b"up"[..]], "{before}");
        assert!(up.rule419() && !f.glued, "{before}: {}", up.token());
        assert!(f.summary_max(4096).contains("F:up:.php:"), "{before}");
    }
}

#[test]
fn php_reads_other_parts_only_from_a_marked_body() {
    // PHP's limits are not the edge's to know. Whatever they are: unless the
    // facts say glued=1, every part PHP registers is one the scanner lists,
    // with its size, and PHP is found in every one that holds it.
    if std::env::var("CFM_BODY_PHP").as_deref() != Ok("1") {
        eprintln!("php_diff: set CFM_BODY_PHP=1 to run against php -S");
        return;
    }
    // the scanner as the edge runs it, and one that skips files PHP reads
    let phps = [
        (ALL_FILES, start(1, "1000", "20")),
        (ALL_FILES, start(2, "6000", "20")),
        (ALL_FILES, start(3, "64M", "1")),
        (1, start(4, "64M", "20")),
        (1, start(5, "1000", "20")),
    ];
    let mut all = over_limit_cases();
    let own = all.len();
    // (a boundary PHP refuses, as above: it reads nothing there)
    let read = |ct: &[u8]| cfm_body::boundary_of(ct).is_none_or(|b| b.len() <= 5116);
    all.extend(cases().into_iter().filter(|(ct, _)| read(ct)));
    let (mut bad, mut others) = (Vec::new(), [0usize; 5]);
    for (i, (ct, body)) in all.iter().enumerate() {
        for (n, (uploads, php)) in phps.iter().enumerate() {
            let f = scan_uploads(ct, body, *uploads);
            let (pp, pf, pm) = ask_php(php, ct, body);
            let (pp, pf, pm) = (norm(pp), norm(pf), norm(pm));
            let ours = all_parts(&f);
            let (op, _, om) = seen(&f);
            let (op, mut om) = (norm(op), norm(om));
            // an archive under its own name is not searched for PHP, by choice
            let archives = (f.parts.iter()).filter(|p| !p.scanned && p.php_key.is_some());
            om.extend(norm(
                archives.map(|p| (p.php_key.clone().unwrap(), 1)).collect(),
            ));
            let other = if *uploads == 1 {
                // a skipped file has no key to compare: the fields then, and
                // that PHP keeps no file the scanner lists none for
                let files = f.parts.iter().filter(|p| p.file).count();
                pp != op && f.cancelled == 0 || pf.len() > files
            } else {
                pp.iter()
                    .any(|(k, n)| !ours.contains(&(false, k.clone(), *n)))
                    || pf.iter().any(|(k, n)| {
                        !(ours.iter()).any(|(f, o, m)| *f && o == k && (*n == -2 || m == n))
                    })
                    || pm.keys().any(|k| !om.contains_key(k))
            };
            others[n] += usize::from(other);
            if other && !f.glued {
                let end = String::from_utf8_lossy(&body[body.len().saturating_sub(500)..]);
                bad.push(format!("case {i} php {n} len={} ...{end:?}\n php  post={pp:?} files={pf:?} marked={pm:?}\n ours {ours:?} marked={om:?}", body.len()));
            }
        }
    }
    println!("{own} own cases; PHP read other parts in {others:?}");
    assert!(
        others.iter().all(|&n| n >= 15),
        "the cases reach no such reading: {others:?}"
    );
    assert!(
        bad.is_empty(),
        "{} differ unmarked:\n{}",
        bad.len(),
        bad[..bad.len().min(6)].join("\n")
    );
}
