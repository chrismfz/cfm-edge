//! `Facts::ranges`: where the parts PHP registers stand in the body.
mod common;
use cfm_body::{Facts, Limits, Policy, Range, Scanner};
use common::*;

const CT: &[u8] = b"multipart/form-data; boundary=b";

fn ranges(body: &[u8], upto: u64) -> Facts {
    let mut s = Scanner::new(needles(), CT, Limits::default(), Policy::default()).with_ranges(upto);
    s.feed(body);
    s.finish()
}

fn part(head: &str, content: &[u8]) -> Vec<u8> {
    [
        format!("--b\r\nContent-Disposition: form-data; {head}\r\n\r\n").as_bytes(),
        content,
        b"\r\n",
    ]
    .concat()
}

fn text(body: &[u8], r: &Range) -> String {
    String::from_utf8_lossy(&body[r.start as usize..r.end as usize]).into_owned()
}

#[test]
fn every_part_php_registers_with_its_bytes() {
    let long = "n".repeat(3000);
    let b = [
        &part("name=\"a.b[c]\"", b"one\r\r\n\r\n--")[..],
        &part("name=\"\"", b"no name: not registered"),
        &part("name=\"[x]\"", b"nor this"),
        &part("name=\"[x]\"; filename=y", b"nor this file"),
        &part(
            "name=up; filename=\"C:\\\\dir\\\\Shell.PHP\"\r\nContent-Type: Image/PNG; q=1",
            b"\x89PNG\r\n\x1a\n",
        ),
        &part("name=none; filename=\"\"", b"an empty file name: not read"),
        &part(&format!("name={long}; filename={long}x"), b"<?php"),
        &part("filename=anon", b""),
        b"--b--\r\n",
    ]
    .concat();
    let f = ranges(&b, u64::MAX);
    let got: Vec<_> = f
        .ranges
        .iter()
        .map(|r| {
            let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            (
                r.file,
                s(&r.name),
                s(&r.filename),
                s(&r.ct),
                r.class.name(),
                text(&b, r),
            )
        })
        .collect();
    let want = |file, n: &str, f: &str, ct: &str, class, t: &str| {
        (
            file,
            n.to_string(),
            f.to_string(),
            ct.to_string(),
            class,
            t.to_string(),
        )
    };
    assert_eq!(got.len(), 4);
    assert_eq!(
        got[0],
        want(false, "a.b[c]", "", "", "text", "one\r\r\n\r\n--")
    );
    let png = String::from_utf8_lossy(b"\x89PNG\r\n\x1a\n").into_owned();
    assert_eq!(
        got[1],
        want(true, "up", "Shell.PHP", "Image/PNG", "png", &png)
    );
    // a name is whole, however long
    assert_eq!(
        got[2],
        want(true, &long, &format!("{long}x"), "", "php", "<?php")
    );
    assert_eq!(got[3], want(true, "0", "anon", "", "empty", ""));
    // without it, none; and nothing else differs
    let mut off = ranges(&b, 0);
    assert!(off.ranges.is_empty());
    off.ranges = f.ranges.clone();
    assert_eq!(off, f);
}

/// Only the parts that start in the first bytes; one that does is reported to
/// its end.
#[test]
fn bounded_by_where_a_part_starts() {
    let mut b = Vec::new();
    for i in 0..3000 {
        b.extend(part(&format!("name=p{i}"), b"v"));
    }
    b.extend_from_slice(b"--b--\r\n");
    let all = ranges(&b, u64::MAX).ranges;
    assert_eq!(all.len(), 3000); // the facts list 256
    for upto in [1u64, 2048, all[40].start - 1, all[40].start, 32768] {
        let f = ranges(&b, upto);
        let want: Vec<Range> = all.iter().filter(|r| r.start <= upto).cloned().collect();
        assert_eq!(f.ranges, want);
    }
}

/// A file cancelled at MAX_FILE_SIZE: whole, and the part PHP finds inside it.
#[test]
fn both_readings_of_a_cancelled_file() {
    let mut c = vec![b'x'; 10300];
    c.splice(
        10238..,
        part("name=h; filename=in.php", b"<?php").into_iter(),
    );
    let b = [
        &part("name=MAX_FILE_SIZE", b"9")[..],
        &part("name=f; filename=x", &c),
        &part("name=z", b"after"),
        b"--b--\r\n",
    ]
    .concat();
    let names = |upto| -> Vec<String> {
        let f = ranges(&b, upto);
        assert!(f.ranges.windows(2).all(|w| w[0].start <= w[1].start));
        f.ranges
            .iter()
            .map(|r| String::from_utf8_lossy(&r.name).into_owned())
            .collect()
    };
    assert_eq!(names(u64::MAX), ["MAX_FILE_SIZE", "f", "h", "z"]);
    // the same list, however the body came
    let whole = ranges(&b, u64::MAX).ranges;
    for n in [1, 7, 100, 4096, 10260, 10290] {
        let mut s = Scanner::new(needles(), CT, Limits::default(), Policy::default())
            .with_ranges(u64::MAX);
        for c in b.chunks(n) {
            s.feed(c);
        }
        assert_eq!(s.finish().ranges, whole, "chunks of {n}");
    }
    assert_eq!(names(2048), ["MAX_FILE_SIZE", "f"]);
}

/// A file's declared type is whole, as far as the reader keeps the body; the
/// facts read its first 256 bytes, with or without ranges.
#[test]
fn a_files_type_is_whole() {
    let ct = format!("{}<?php", "a".repeat(300));
    let head = format!("name=f; filename=x\r\nContent-Type: {ct}; q=1");
    let b = [&part(&head, b"v")[..], b"--b--\r\n"].concat();
    let f = ranges(&b, 4096);
    assert_eq!(f.ranges[0].ct, ct.as_bytes());
    assert_eq!(f.parts, ranges(&b, 0).parts);
}
