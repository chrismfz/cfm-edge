//! `Facts::glued` (`glued=1` on the line): the body's own delimiter inside a
//! file, which PHP reads on from when one of its own limits, not the edge's to
//! know, ends the file there. tests/php_diff.rs holds it against a real PHP.
mod common;
use common::*;

const CT: &[u8] = b"multipart/form-data; boundary=bnd";

fn file(name: &str, filename: &str, content: &[u8]) -> Vec<u8> {
    let head = format!(
        "--bnd\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\r\n"
    );
    [head.as_bytes(), content, b"\r\n"].concat()
}

fn field(name: &str, content: &[u8]) -> Vec<u8> {
    let head = format!("--bnd\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n");
    [head.as_bytes(), content, b"\r\n"].concat()
}

fn body(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut b = parts.concat();
    b.extend_from_slice(b"--bnd--\r\n");
    b
}

fn glued(b: &[u8]) -> bool {
    let whole = scan(CT, b);
    // the same whatever the buffers it comes in
    for n in [1, 2, 3, 7, 4096] {
        let mut s = cfm_body::Scanner::new(needles(), CT, Default::default(), Default::default())
            .with_ranges(u64::MAX);
        b.chunks(n).for_each(|c| s.feed(c));
        assert_eq!(s.finish(), whole, "chunks of {n}");
    }
    assert_eq!(whole.summary().contains(" glued=1 "), whole.glued);
    whole.glued
}

#[test]
fn a_delimiter_line_inside_a_file_marks_the_body() {
    for magic in [&b""[..], b"PK\x03\x04", b"\xff\xd8\xff\xe0", b"%PDF-1.4"] {
        for at in [0, 5, 500, 511, 512, 513, 5119, 20000] {
            for line in [
                "--bnd\r\n",
                "--bnd\n",
                "--bnd",
                "--bnd\r",
                "--bnd\0x\n",
                "--bn--bnd\n",
                "--bnd--bnd\n",
            ] {
                let mut c = magic.to_vec();
                c.resize(at.max(magic.len()), b'x');
                c.extend_from_slice(line.as_bytes());
                assert!(
                    glued(&body(&[file("a", "a.jpg", &c)])),
                    "{magic:?} {at} {line:?}"
                );
                c.extend_from_slice(b"X: y");
                // followed by more, only a line is one
                let want = line != "--bnd" && line != "--bnd\r";
                assert_eq!(
                    glued(&body(&[file("a", "a.jpg", &c)])),
                    want,
                    "{magic:?} {at} {line:?} +"
                );
            }
        }
    }
}

#[test]
fn what_senders_send_is_not_marked() {
    let big = vec![b'x'; 20000];
    for c in [
        &b""[..],
        b"--bn",
        b"--bndX\r\n",
        b"x --bnd--\r\n",
        b"x --bnd \r\n",
        b"x\r\n--bn\r\n",
        b"x --BND\r\n",
        b"bnd\r\n",
    ] {
        let all = [
            file("a", "a.jpg", c),
            file("b", "b.zip", &[b"PK\x03\x04", &big[..], c].concat()),
            file("none", "", b""),
            field("t", b"x"),
        ];
        assert!(!glued(&body(&all)), "{:?}", String::from_utf8_lossy(c));
    }
    // a field has no limit that ends it: PHP reads it whole
    assert!(!glued(&body(&[field("t", b"see --bnd\r\nhere")])));
    let long = [&big[..], b" --bnd\r\nhere"].concat();
    assert!(!glued(&body(&[field("t", &long)])));
    // no file chosen, and no line end before the next part: PHP skips it, always
    let none = b"--bnd\r\nContent-Disposition: form-data; name=\"n\"; filename=\"\"\r\n\r\n";
    assert!(!glued(&body(&[none.to_vec(), field("t", b"x")])));
    // a delimiter at a line's start ends the file, for every PHP
    assert!(!glued(&body(&[file(
        "a",
        "a",
        b"x\n--bnd\nContent-Disposition: form-data; name=q\n\nx"
    )])));
}

#[test]
fn a_file_the_scanner_skips_is_searched_too() {
    // PHP may read it: a name whose brackets do not close, more files than read
    let skipped = |c: &[u8]| {
        body(&[
            file("x[", "a.jpg", b"x"),
            file("b", "b.jpg", c),
            field("t", b"x"),
        ])
    };
    assert!(glued(&skipped(b"--bnd\r\nX: y")));
    assert!(glued(&skipped(b"text --bnd\r\nX: y")));
    assert!(glued(&skipped(b"line\r\nX --bnd\n")));
    assert!(glued(&skipped(
        &[&vec![b'x'; 5120][..], b"--bnd\r\nX: y"].concat()
    )));
    assert!(!glued(&skipped(b"line\r\n--bndX\r\nmore --bndX\r\nline")));
    assert!(!glued(&skipped(b"line\r\n\r\n")));
    assert!(!glued(&skipped(b"")));
}

#[test]
fn the_line_says_it_after_pm() {
    let mut c = vec![b'x'; 40000];
    c.extend_from_slice(b"<?php --bnd\r\n");
    let line = scan(CT, &body(&[file("a", "a.txt", &c)])).summary_max(4096);
    assert!(line.contains(" past=1 pm=1 glued=1 F:a:"), "{line}");
}

#[test]
fn a_boundary_that_overlaps_itself() {
    let ct = b"multipart/form-data; boundary=-";
    let b = |c: &str| {
        format!("---\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a\"\r\n\r\n{c}\r\n-----\r\n")
    };
    assert!(scan(ct, b("ppp----\nX: y").as_bytes()).glued);
    assert!(scan(ct, b("ppp---\nX: y").as_bytes()).glued);
    assert!(!scan(ct, b("ppp--\nX: y").as_bytes()).glued);
}

/// Delimiters, line ends, NULs and PHP around byte 512, where the class is
/// decided: the same facts for every cut (independent review, 2026-12-23).
#[test]
fn the_same_facts_for_every_cut_around_the_first_512_bytes() {
    let mut rng = Rng(7);
    for bnd in ["b", "-", "b--b"] {
        let ct = format!("multipart/form-data; boundary={bnd}");
        let d = format!("--{bnd}");
        let cd = "Content-Disposition: form-data; name=";
        let toks = [
            &d,
            &d,
            "\n",
            "\r\n",
            "\r",
            "\0",
            "\0",
            "-",
            "y",
            "<?php ",
            "<?=`id`?>",
            "\nX: y\n\n",
            "system($_GET[1])",
        ];
        for _ in 0..8000 {
            let magic = [&b"PK\x03\x04"[..], b"\xff\xd8\xff\xe0", b""];
            let mut c = magic[rng.below(3)].to_vec();
            c.resize(512 - rng.below(20), b'y');
            for _ in 0..rng.below(12) {
                c.extend_from_slice(toks[rng.below(toks.len())].as_bytes());
            }
            let mut b = Vec::new();
            if rng.below(3) == 0 {
                b.extend(format!("{d}\r\n{cd}\"MAX_FILE_SIZE\"\r\n\r\n1\r\n").bytes());
                let mut p = vec![b'p'; 10238 - rng.below(8)];
                p.extend(format!("{d}\n{cd}\"q\"; filename=\"q.zip\"\n\n").bytes());
                p.append(&mut c);
                c = p;
            }
            b.extend(format!("{d}\r\n{cd}\"d\"; filename=\"a.zip\"\r\n\r\n").bytes());
            b.append(&mut c);
            b.extend(format!("\r\n{d}--\r\n").bytes());
            let whole = scan(ct.as_bytes(), &b);
            for one in [true, false] {
                let mut s = cfm_body::Scanner::new(
                    needles(),
                    ct.as_bytes(),
                    Default::default(),
                    Default::default(),
                )
                .with_ranges(u64::MAX);
                let mut i = 0;
                while i < b.len() {
                    let e = (i + if one { 1 } else { 1 + rng.below(400) }).min(b.len());
                    s.feed(&b[i..e]);
                    i = e;
                }
                assert_eq!(s.finish(), whole, "{:?}", String::from_utf8_lossy(&b));
            }
        }
    }
}
