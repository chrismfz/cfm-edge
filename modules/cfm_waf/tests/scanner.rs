//! The engine against `cfm_body`, which the module reads the parts from.
use cfm_body::markers::Needles;
use cfm_body::{magic, Limits, Policy, Scanner};
use cfm_waf::{form, Body, BodyStatus, Part, Request, RuleSet};

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 33) as usize % n
    }
}

#[test]
fn the_classes_are_the_scanners() {
    let names: Vec<&str> = magic::Class::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(cfm_waf::CLASSES, names);
}

/// The engine's reader of urlencoded pairs is the scanner's: names, sizes,
/// offsets, and which pairs PHP registers.
#[test]
fn the_pairs_are_the_scanners() {
    let needles = Needles::new();
    let limits = Limits {
        max_parts: 1 << 20,
        max_name: 1 << 20,
        ..Limits::default()
    };
    let bits: &[&[u8]] = &[
        b"&", b"&", b"=", b"=", b"%", b"%4", b"%41", b"%3c", b"%00", b"%5B", b"%20", b"+", b"[",
        b"]", b" ", b"a", b"zz", b"%g1", b"%%", b".", b"\0", b"\r\n",
    ];
    let mut r = Rng(0x9E3779B97F4A7C15);
    for n in 0..20_000 {
        let mut b = Vec::new();
        for _ in 0..r.below(24) {
            b.extend_from_slice(bits[r.below(bits.len())]);
        }
        let mut s = Scanner::new(
            &needles,
            b"application/x-www-form-urlencoded",
            limits.clone(),
            Policy::default(),
        );
        s.feed(&b);
        let f = s.finish();
        let got: Vec<_> = form::pairs(&b)
            .map(|p| {
                let name = form::decode(p.name).into_owned();
                (form::registers(&name), form::decode(p.value).len(), name)
            })
            .collect();
        let want: Vec<_> = f
            .parts
            .iter()
            .map(|p| (p.php_key.is_some(), p.size as usize, p.name.clone()))
            .collect();
        if b.is_empty() {
            assert!(want.is_empty());
            continue;
        }
        assert_eq!(got, want, "{n}: {:?}", String::from_utf8_lossy(&b));
        for (p, q) in form::pairs(&b).zip(&f.parts) {
            if b[..p.value_at].last() == Some(&b'=') {
                assert_eq!(p.value_at as u64, q.raw_start, "{n}");
            }
            assert_eq!(&b[p.name_at..][..p.name.len()], p.name);
        }
    }
}

/// A real multipart body through both: the hit's offset is the needle's.
#[test]
fn a_part_through_both() {
    let b = b"--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nneedle\r\n\
--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"C:\\\\x\\\\Y.txt\"\r\nContent-Type: Text/Plain; x=y\r\n\r\n\
a needle\r\n--b--\r\n";
    let needles = Needles::new();
    let ct = b"multipart/form-data; boundary=b";
    let mut s = Scanner::new(&needles, ct, Limits::default(), Policy::default()).with_ranges(4096);
    s.feed(b);
    let f = s.finish();
    let parts: Vec<Part> = f
        .ranges
        .iter()
        .map(|r| Part {
            file: r.file,
            name: &r.name,
            filename: &r.filename,
            ct: &r.ct,
            class: r.class.name(),
            start: r.start as usize,
            end: r.end as usize,
        })
        .collect();
    let set = RuleSet::load(
        br#"{"version": 1, "rules": [
        {"id": 1, "tag": "A", "where": [{"t": "file"}], "match": [{"op": "pm", "v": "needle"}]},
        {"id": 2, "tag": "B", "where": [{"t": "file_name"}], "match": [{"op": "eq", "v": "Y.txt"}]},
        {"id": 3, "tag": "C", "where": [{"t": "file_ct"}], "match": [{"op": "eq", "v": "Text/Plain"}]},
        {"id": 4, "tag": "D", "where": [{"t": "field"}], "match": [{"op": "eq", "v": "needle"}]}]}"#,
    );
    let (hits, nr) = set.eval(&Request {
        method: b"POST",
        headers: &[],
        raw: b,
        body_len: b.len() as u64,
        body: Body::Parts(&parts),
        body_status: BodyStatus::Ok,
        whole: None,
    });
    assert!(nr.is_empty());
    assert_eq!(hits.iter().map(|h| h.id).collect::<Vec<_>>(), [1, 2, 3, 4]);
    let at = |n: usize| {
        b.windows(6)
            .enumerate()
            .filter(|(_, w)| w == b"needle")
            .nth(n)
            .unwrap()
            .0
    };
    assert_eq!((hits[0].offset, hits[3].offset), (at(1), at(0)));
}
