//! What one body can make the scanner keep. A client may hold a request open for
//! as long as it sends a byte now and then, a hundred at a time: what the
//! scanner holds must be small, whatever the body (2026-12-22 review: names of
//! 64 KB, kept whole in every listed part, held 148 MB for one request).
#[path = "common/mod.rs"]
mod common;
use cfm_body::{Limits, Policy, Scanner};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;
static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let n = NOW.fetch_add(l.size(), Relaxed) + l.size();
        PEAK.fetch_max(n, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Counting = Counting;

/// The peak while a body made of `head` and `n` times `unit` is read, fed in
/// 64 KB pieces and never held whole (as ngx_cfm's limits are).
fn peak(ct: &[u8], head: &[u8], unit: &[u8], n: usize) -> usize {
    common::needles();
    let limits = Limits {
        php_max_file_uploads: Limits::ALL_FILES,
        ..Default::default()
    };
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    let mut s = Scanner::new(common::needles(), ct, limits, Policy::default());
    s.feed(head);
    for _ in 0..n {
        for c in unit.chunks(65536) {
            s.feed(c);
        }
    }
    let f = s.finish();
    let line = f.summary_max(4096);
    assert!(line.len() <= 4096);
    PEAK.load(Relaxed) - before
}

#[test]
fn no_body_makes_the_scanner_hold_much() {
    // one test: the counter is the process's
    // (4 KB a part that holds every marker there is, 3300 parts: what the
    // counts per place allow, 6 * max_evidence_files and max_parts; "every
    // place full" comes closest)
    const MOST: usize = 14 << 20;
    let mp = b"multipart/form-data; boundary=b";
    let ue = b"application/x-www-form-urlencoded";
    let long = "n".repeat(65000);
    let part = |name: &str, file: &str, body: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{file}\"\r\nContent-Type: image/gif\r\n\r\n{body}\r\n").into_bytes()
    };
    let evil = "<?php system($_GET[1]);";
    // (a space behind each: `b374k` counts as a word only)
    let every: String = cfm_body::markers::NEEDLES
        .iter()
        .map(|n| format!("{} ", n.1))
        .collect();
    let mfs = b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n9\r\n";
    // a file MAX_FILE_SIZE cancels, with a shell glued into it
    let glued = |name: &str, body: &str| {
        let inner = String::from_utf8(part(name, "s.php", body)).unwrap();
        part(
            name,
            "s.php",
            &format!("{}{}", "x".repeat(10238), inner.trim_end()),
        )
    };
    // ... with a 256-byte file name and a type that is not UTF-8
    let wide = part(&every, &format!("{}.gif", "n".repeat(300)), &every);
    let at = wide.windows(9).position(|w| w == b"image/gif").unwrap();
    let wide = [&wide[..at], &[0xff; 256], &wide[at + 9..]].concat();
    // a file whose hidden file is cancelled in turn, a thousand times over
    let one = &wide[..wide.len() - 2];
    let mut chain = part("o", "o.gif", &"x".repeat(10238));
    chain.truncate(chain.len() - 2);
    for _ in 0..1000 {
        chain.extend_from_slice(one);
        chain.extend(vec![b'x'; 10238 - every.len()]);
    }
    // every place full at once: chains of files 419 blocks on, files 418 blocks
    // on and odd ones, a thousand hidden in one cancelled file; then the same
    // three openly, where a hidden field without a blank line swallows the next
    // file's headers, so PHP never counts a file the facts list
    let quoted = every.replace('"', "\\\"");
    let no_php: String = cfm_body::markers::NEEDLES
        .iter()
        .filter(|n| !cfm_body::php_context(n.0))
        .map(|n| n.1)
        .collect();
    let kind = |i: usize, size: usize| {
        let (magic, ext, body) = [
            ("GIF89a", "gif", &every),
            ("zz", "txt", &every),
            ("zz", "txt", &no_php),
        ][i % 3];
        let n = "n".repeat(256);
        let mut b = format!(
            "--b\nContent-Disposition:;name=\"{quoted}{n}\";filename=\"{n}.{ext}\"\nContent-Type:"
        )
        .into_bytes();
        b.extend([0xff; 256]);
        b.extend_from_slice(b"\n\n");
        let to = b.len() + size;
        b.extend(format!("{magic}{body}").bytes());
        b.resize(to.max(b.len()), b'x');
        b
    };
    let mut places = vec![b'a'; 40000];
    places.push(b'\n');
    for i in 0..3 {
        places.extend(kind(i, 10238).repeat(1000));
        places.push(b'\n');
    }
    for i in 0..1800 {
        places.extend(kind(i, 10238));
        places.extend_from_slice(b"--b\nContent-Disposition:;name=q\n");
        places.extend(kind(i, 0));
        places.push(b'\n');
    }
    let cases: Vec<(&str, &[u8], &[u8], Vec<u8>, usize)> = vec![
        ("every place full", mp, mfs, places, 1),
        ("long names", mp, b"", part(&long, "s.php", evil), 1100),
        (
            "long file names",
            mp,
            b"",
            part("a", &format!("{long}.php"), evil),
            1500,
        ),
        ("every marker", mp, b"", part(&every, "s.php", &every), 8000),
        (
            "long names in cancelled files",
            mp,
            mfs,
            glued(&long, evil),
            1500,
        ),
        (
            "every marker in cancelled files",
            mp,
            mfs,
            glued(&every, &every),
            1500,
        ),
        (
            "every marker, both quotas",
            mp,
            mfs,
            [&chain[..], b"\r\n", &wide.repeat(300)[..]].concat(),
            3,
        ),
        (
            "long urlencoded names",
            ue,
            b"",
            format!("{long}=<?php&").into_bytes(),
            1500,
        ),
        ("tiny pairs", ue, b"", b"a&".repeat(32768), 100),
        (
            "tiny parts",
            mp,
            b"",
            b"--b\nContent-Disposition:;name=a\n\n\n".repeat(1000),
            100,
        ),
        (
            "one long header",
            mp,
            b"--b\r\nContent-Type: ",
            vec![b'x'; 65536],
            200,
        ),
    ];
    let mut over = Vec::new();
    for (what, ct, head, unit, n) in &cases {
        let p = peak(ct, head, unit, *n);
        eprintln!(
            "{what}: {} KB for a body of {} MB",
            p >> 10,
            (unit.len() * n) >> 20
        );
        if p > MOST {
            over.push(*what);
        }
    }
    assert!(over.is_empty(), "over {} MB: {over:?}", MOST >> 20);
}
