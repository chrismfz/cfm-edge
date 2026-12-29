//! The rules that read an uploaded file, on uploads no browser sends: parts without a name or
//! with one PHP refuses, broken headers, a boundary said twice. What counts is what PHP stores:
//! `CFM_BODY_PHP=1` (`make test-rust`) asks a real one, and each rule has to say of the request
//! what it says of the files PHP kept, sent again as a browser would.
use lua::Gen;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use twins::{Rule, Twins};

#[allow(dead_code)]
mod lua;
#[allow(dead_code)]
mod twins;

const RULES: [Rule; 5] = [
    ("rule_402", include_str!("fixtures/rule-402.json")),
    ("rule_412", include_str!("fixtures/rule-412.json")),
    ("rule_414", include_str!("fixtures/rule-414.json")),
    ("rule_415", include_str!("fixtures/rule-415.json")),
    ("rule_401", include_str!("fixtures/rule-401.json")),
];

struct Server(Child, u16);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> Server {
    // below the ports the system gives to connections (32768 on), one of which may be taken
    let port = 10000 + (std::process::id() % 10000) as u16;
    let set = ["post_max_size=64M", "upload_max_filesize=64M", "max_file_uploads=1000", "max_input_vars=100000", "file_uploads=1", "display_errors=0"];
    let child = Command::new("php")
        .arg("-n")
        .args(set.iter().flat_map(|s| ["-d", s]))
        .args(["-S", &format!("127.0.0.1:{port}"), concat!(env!("CARGO_MANIFEST_DIR"), "/tests/php_files.php")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("CFM_BODY_PHP=1 but `php` does not run");
    let server = Server(child, port);
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return server;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("php -S did not listen on {port}");
}

type File = (Vec<u8>, Vec<u8>, Vec<u8>);
fn stored(s: &Server, cts: &[&str], body: &[u8]) -> Vec<File> {
    let mut c = TcpStream::connect(("127.0.0.1", s.1)).unwrap();
    let mut head = format!("POST / HTTP/1.0\r\nHost: x\r\nContent-Length: {}\r\n", body.len());
    head.push_str(&format!("Content-Type: {}\r\nConnection: close\r\n\r\n", cts.join(", ")));
    c.write_all(&[head.as_bytes(), body].concat()).unwrap();
    let mut a = Vec::new();
    c.read_to_end(&mut a).unwrap();
    let a = String::from_utf8(a).unwrap();
    let one = |w: &str| {
        let v: Vec<Vec<u8>> = w.split('=').map(lua::unhex).collect();
        (v[0].clone(), v[1].clone(), v[2].clone())
    };
    a.split_once("\r\n\r\n").unwrap().1.split_ascii_whitespace().map(one).collect()
}

#[rustfmt::skip]
const HEADS: &[&str] = &[
    "form-data; name=\"f\"; filename=\"a.jpg\"", "form-data; name=\"f\"; filename=\"a.jpg\"", "form-data; name=\"g\"; filename=\"b.PNG\"",
    "form-data; name=\"t\"", "form-data; name=\"f\"; filename=\"\"", "form-data; name=\"f\"; filename=", "form-data; name=\"\"; filename=\"a.jpg\"",
    "form-data; filename=\"a.jpg\"", "form-data", "form-data; name=\"a[b\"; filename=\"a.jpg\"", "form-data; name=\"[a]\"; filename=\"a.jpg\"",
    "form-data; name=\"a[b]c\"; filename=\"a.jpg\"", "form-data; name=\"a]b\"; filename=\"a.jpg\"", "form-data; name=\"a[]\"; filename=\"a.jpg\"",
    "form-data; name=f; filename=a.jpg", "form-data; name='f'; filename='a.jpg'", "form-data; name=\"f\0g\"; filename=\"a.jpg\"",
    "form-data; name=\"f\"; filename=\"a\\\"b.jpg\"", "form-data; name=\"f\"; filename=\"a\0.jpg\"", "form-data; name=\"f\0\"; filename=\"a.jpg\"\0",
    "form-data; name=\"f\"; file\r\nname=\"a.jpg\"", "form-data; name=\"f\"; filename=\"x/a.jpg\"", "form-data; name=\"f\"; filename=\"a.jpg/\"",
    "name=\"f\"; filename=\"a.jpg\"", "form-data name=\"f\"; filename=\"a.jpg\"", "form-data;name=\"f\";filename=\"a.jpg\"", "form-data; name=\"f; filename=\"a.jpg\"",
];
#[rustfmt::skip]
const WORDS: &[&[u8]] = &[
    b"<?PHP", b"<?=$x", b"<? $a=$_GET[1];$a();", b"<?abc(\xff", b"<JSP:x", b"push graphic-context", b"$_post", b"<? ", b"<script language='php'>",
    b"\xff\xd8\xff", b"GIF89a", b"%PDF-1", b"text", b"text", b"\r\n", b"\n", b"\r\n--b\r\n", b"--b", b"\r\n--b--\r\n", b"\0", b"a", b".",
    b"PK\x03\x04\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x05\0\0\0a.php",
];

fn upload(g: &mut Gen) -> (Vec<&'static str>, Vec<u8>) {
    let cts: &[&[&str]] = &[
        &["multipart/form-data; boundary=b"], &["multipart/form-data; boundary=b"], &["multipart/form-data; boundary=b"], &["multipart/form-data; boundary=b"],
        &["Multipart/Form-Data;boundary=\"b\""], &["multipart/form-data; boundary=b; boundary=c"], &["multipart/form-data; boundary=c; boundary=b"],
        &["multipart/form-data, boundary=b"], &["multipart/form-data", "boundary=b"], &["", "multipart/form-data; boundary=b"], &["multipart/form-data; Boundary=b"],
        &["text/plain; x=multipart/form-data; boundary=b"], &["multipart/form-data;xboundary=b"], &["multipart/form-data; boundary=b,c"],
    ];
    let mut b: Vec<u8> = [&b""[..], b"", b"", b"x\r\n", b"\r\n", b"--c\r\n"][g.next(6)].to_vec();
    for _ in 0..1 + g.next(4) {
        let nl: &[u8] = if g.next(8) == 0 { b"\n" } else { b"\r\n" };
        b.extend_from_slice(if g.next(16) == 0 { b"--c" } else { b"--b" });
        b.extend_from_slice([&b""[..], b"", b"", b"", b"", b"", b" ", b"x"][g.next(8)]);
        b.extend_from_slice(nl);
        let head = HEADS[if g.next(3) == 0 { g.next(HEADS.len()) } else { g.next(4) }];
        if g.next(10) == 0 {
            b.extend_from_slice(b"X: 1");
            b.extend_from_slice(nl);
        }
        b.extend_from_slice([&b"Content-Disposition: "[..], b"Content-Disposition: ", b"content-disposition:", b"Content-Disposition : "][g.next(4)]);
        // a name for 401, now and then folded in the middle of it
        let head = match g.next(24) {
            0..=2 => head.replace(".jpg", ".php"),
            3 => head.replace(".jpg", ".p\r\nhp"),
            4 => head.replace("a.jpg", ".user.ini"),
            _ => head.to_string(),
        };
        b.extend_from_slice(head.as_bytes());
        b.extend_from_slice(nl);
        match g.next(6) {
            0 | 1 => { b.extend_from_slice(b"Content-Type: image/jpeg"); b.extend_from_slice(nl) }
            2 => { b.extend_from_slice(b"Content-Disposition: form-data; name=\"z\"; filename=\"z.gif\""); b.extend_from_slice(nl) }
            _ => {}
        }
        if g.next(20) > 0 {
            b.extend_from_slice(nl);
        }
        if g.next(12) == 0 {
            b.extend(std::iter::repeat_n(b'.', 1900 + g.next(200)));
        }
        for _ in 0..g.next(5) {
            b.extend_from_slice(g.of(WORDS));
        }
        b.extend_from_slice(nl);
    }
    b.extend_from_slice([&b"--b--\r\n"[..], b"--b--", b""][g.next(3)]);
    (cts[g.next(cts.len())].to_vec(), b)
}

/// The files, as a browser sends them.
fn again(files: &[File]) -> Vec<u8> {
    let mut b = Vec::new();
    for (i, (name, ct, v)) in files.iter().enumerate() {
        b.extend_from_slice(format!("--qqqqqqq\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"").as_bytes());
        b.extend(name.iter().filter(|c| !b"\"\\\r\n".contains(c)));
        b.extend_from_slice(b"\"\r\nContent-Type: ");
        b.extend_from_slice(ct);
        b.extend_from_slice(b"\r\n\r\n");
        b.extend_from_slice(v);
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(b"--qqqqqqq--\r\n");
    b
}

/// No file that PHP keeps is missed. (The other way round the rules are stricter than PHP on
/// purpose: 402 and 414 read the body's bytes, and an upload that PHP gave up on is read all the same.)
#[test]
fn as_php_stores_them() {
    if std::env::var("CFM_BODY_PHP").is_err() {
        return;
    }
    let (t, php) = (Twins::new(&RULES), start());
    let mut g = Gen(std::env::var("CFM_BODY_PHP_SEED").ok().map_or(0x40_2415, |s| s.parse().unwrap()));
    let rounds: usize = std::env::var("CFM_BODY_PHP_N").ok().map_or(3000, |s| s.parse().unwrap());
    let mut n = std::collections::BTreeMap::new();
    for _ in 0..rounds {
        let (cts, b) = upload(&mut g);
        let files = stored(&php, &cts, &b);
        let clean = again(&files);
        for (rule, _) in RULES {
            // 402 reads the first 2 KB, and the files stand elsewhere in the body they are sent again in
            if rule == "rule_402" && b.len().max(clean.len()) > 2048 {
                continue;
            }
            let ours = t.ask(rule, &cts, &b);
            let kept = t.ask(rule, &["multipart/form-data; boundary=qqqqqqq"], &clean);
            let text = || format!("{rule} says {ours}, of the files PHP stored {kept}: {cts:?} {:?}", String::from_utf8_lossy(&b));
            assert!(kept == "nil" || ours != "nil", "{}", text());
            *n.entry((rule, ours != "nil", kept != "nil")).or_insert(0) += 1;
        }
    }
    println!("{n:?}");
    // each rule had files to say something of, and requests where PHP kept none of them
    for (rule, _) in RULES {
        assert!(n.get(&(rule, true, true)).is_some_and(|&n| n > rounds / 60), "{rule} {n:?}");
    }
}
