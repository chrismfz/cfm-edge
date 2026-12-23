#![allow(dead_code)]
use cfm_body::markers::Needles;
use cfm_body::{Facts, Limits, Policy, Scanner};

pub fn needles() -> &'static Needles {
    use std::sync::OnceLock;
    static N: OnceLock<Needles> = OnceLock::new();
    N.get_or_init(Needles::new)
}

pub fn scan_chunks(ct: &[u8], chunks: &[&[u8]]) -> Facts {
    let mut s =
        Scanner::new(needles(), ct, Limits::default(), Policy::default()).with_ranges(u64::MAX);
    for c in chunks {
        s.feed(c);
    }
    s.finish()
}

pub fn scan(ct: &[u8], body: &[u8]) -> Facts {
    scan_chunks(ct, &[body])
}

pub const MP: &[u8] = b"multipart/form-data; boundary=----WebKitFormBoundaryX7";

pub fn mp_body(parts: &[(&str, Option<&str>, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    for (name, filename, ct, content) in parts {
        b.extend_from_slice(b"------WebKitFormBoundaryX7\r\n");
        let mut cd = format!("Content-Disposition: form-data; name=\"{name}\"");
        if let Some(f) = filename {
            cd.push_str(&format!("; filename=\"{f}\""));
        }
        b.extend_from_slice(cd.as_bytes());
        b.extend_from_slice(b"\r\n");
        if let Some(c) = ct {
            b.extend_from_slice(format!("Content-Type: {c}\r\n").as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(content);
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(b"------WebKitFormBoundaryX7--\r\n");
    b
}

/// xorshift64*: deterministic, no dependency.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}
