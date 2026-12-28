//! What a value holds in base64, and that in base64 again, a byte at a time: for the
//! searches of the whole body ([`crate::whole`]) whose `tf` begins with `base64`.
//!
//! A request keeps a decoder's bits and the first characters of a run; what they make is the
//! worker's, for the length of a call. Two decoders read
//! each value, for nobody says where its base64 stands:
//!
//! - [`Mode::Run`]: every run of base64's characters (either alphabet) of [`MIN`] or more, from
//!   where it begins, as in `eval(base64_decode("PD9w…"))` or a `data:` URI. A line end
//!   behind a whole group of four does not end it.
//! - [`Mode::Php`]: the value from its start as PHP's `base64_decode` reads it, which skips
//!   every other character, `=` too. Of a JSON body, each `"…"` is a value.

/// A shorter run is a word.
pub(crate) const MIN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Mode {
    Run,
    Php,
}

/// 0 to 63 by the character; 62 and 63 of the URL's alphabet are 64 and 65; line ends and
/// tabs 66; the rest 67.
const OF: [u8; 256] = {
    let mut t = [67u8; 256];
    let mut i = 0;
    while i < 26 {
        t[b'A' as usize + i] = i as u8;
        t[b'a' as usize + i] = 26 + i as u8;
        i += 1;
    }
    i = 0;
    while i < 10 {
        t[b'0' as usize + i] = 52 + i as u8;
        i += 1;
    }
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t[b'-' as usize] = 64;
    t[b'_' as usize] = 65;
    t[b'\r' as usize] = 66;
    t[b'\n' as usize] = 66;
    t[b'\t' as usize] = 66;
    t
};

/// Bytes decoded, and behind which byte of the raw body each stands.
#[derive(Default)]
pub(crate) struct Out {
    pub bytes: Vec<u8>,
    pub ends: Vec<u64>,
    /// where in `bytes` another text begins
    pub starts: Vec<usize>,
}

impl Out {
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
        self.starts.clear();
    }

    pub fn put(&mut self, b: u8, end: u64) {
        self.bytes.push(b);
        self.ends.push(end);
    }

    /// Its texts, each up to where in `bytes`; false: the first goes on from the last piece.
    pub fn pieces(&self) -> impl Iterator<Item = (bool, usize)> + '_ {
        let ends = self.starts.iter().skip(1).copied().chain([self.bytes.len()]);
        let first = self.starts.first().copied().unwrap_or(self.bytes.len());
        [(false, first)].into_iter().chain(self.starts.iter().zip(ends).map(|(_, e)| (true, e)))
    }

    /// Another text from here on.
    pub fn start(&mut self) {
        let n = self.bytes.len();
        if self.starts.last() != Some(&n) {
            self.starts.push(n);
        }
    }
}

pub(crate) struct Decoder {
    mode: Mode,
    /// the characters of the group of four that is open
    bits: u32,
    /// characters of the run, or of the value
    n: u64,
    /// this value is not read
    off: bool,
    /// a run's first characters, until it is long enough
    held: [(u8, u64); MIN],
}

impl Decoder {
    pub fn new(mode: Mode) -> Decoder {
        Decoder {
            mode,
            bits: 0,
            n: 0,
            off: false,
            held: [(0, 0); MIN],
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Another value begins.
    pub fn reset(&mut self, out: &mut Out) {
        self.n = 0;
        self.off = false;
        out.start();
    }

    /// This value is not read.
    pub fn skip(&mut self) {
        self.off = true;
    }

    /// Whole groups of four from `k` on, and where they end.
    #[inline]
    fn groups(
        &mut self,
        bytes: &[u8],
        mut k: usize,
        end: &impl Fn(usize) -> u64,
        out: &mut Out,
    ) -> usize {
        while let Some(&[a, b, c, d]) = bytes.get(k..k + 4) {
            let [a, b, c, d] = [a, b, c, d].map(|c| u32::from(OF[c as usize]));
            if (a | b | c | d) > 63 {
                break;
            }
            let n = a << 18 | b << 12 | c << 6 | d;
            out.bytes.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
            out.ends.extend_from_slice(&[end(k + 1), end(k + 2), end(k + 3)]);
            self.n += 4;
            k += 4;
        }
        k
    }

    #[inline]
    fn digit(&mut self, v: u8, end: u64, out: &mut Out) {
        self.bits = self.bits << 6 | u32::from(v);
        self.n += 1;
        match self.n % 4 {
            1 => {}
            2 => out.put((self.bits >> 4) as u8, end),
            3 => out.put((self.bits >> 2) as u8, end),
            _ => out.put(self.bits as u8, end),
        }
    }

    /// The next characters, and where in the raw body each ends.
    #[inline]
    pub fn push(&mut self, bytes: &[u8], end: impl Fn(usize) -> u64, out: &mut Out) {
        match self.mode {
            Mode::Run => self.run(bytes, end, out),
            Mode::Php => self.php(bytes, end, out),
        }
    }

    #[inline]
    fn run(&mut self, bytes: &[u8], end: impl Fn(usize) -> u64, out: &mut Out) {
        let mut k = 0;
        while k < bytes.len() {
            if self.n >= MIN as u64 && self.n % 4 == 0 {
                k = self.groups(bytes, k, &end, out);
            }
            let Some(&c) = bytes.get(k) else { return };
            let at = k;
            k += 1;
            let mut v = OF[c as usize];
            if v > 65 {
                if v == 67 || self.n % 4 != 0 {
                    self.n = 0;
                }
                continue;
            }
            if v > 63 {
                v -= 2;
            }
            if self.n >= MIN as u64 {
                self.digit(v, end(at), out);
                continue;
            }
            self.held[self.n as usize] = (v, end(at));
            self.n += 1;
            if self.n == MIN as u64 {
                self.n = 0;
                out.start();
                for (v, end) in self.held {
                    self.digit(v, end, out);
                }
            }
        }
    }

    #[inline]
    fn php(&mut self, bytes: &[u8], end: impl Fn(usize) -> u64, out: &mut Out) {
        let mut k = 0;
        while k < bytes.len() && !self.off {
            if self.n % 4 == 0 {
                k = self.groups(bytes, k, &end, out);
            }
            let Some(&c) = bytes.get(k) else { return };
            let v = OF[c as usize];
            if v < 64 {
                self.digit(v, end(k), out);
            }
            k += 1;
        }
    }
}

/// A raw body's bytes as its decoders read them: JSON's escapes undone (`\/`, `\n`,
/// `\u002b`), and each `"` another value's start.
#[derive(Default)]
pub(crate) struct Escapes {
    /// 0: none open; 1: behind the `\`; 2 to 5: digits of a `\u` still to come, but for one
    open: u8,
    code: u32,
}

/// What a raw byte is for the decoders.
pub(crate) enum Raw {
    Nothing,
    Byte(u8),
    Quote,
}

impl Escapes {
    #[inline]
    pub fn read(&mut self, b: u8) -> Raw {
        match self.open {
            0 => match b {
                b'\\' => {
                    self.open = 1;
                    Raw::Nothing
                }
                b'"' => Raw::Quote,
                _ => Raw::Byte(b),
            },
            1 => {
                self.open = 0;
                match b {
                    b'n' | b'r' | b't' => Raw::Byte(b'\n'),
                    b'u' => {
                        (self.open, self.code) = (5, 0);
                        Raw::Nothing
                    }
                    b'b' | b'f' => Raw::Byte(0),
                    _ => Raw::Byte(b),
                }
            }
            _ => match (b as char).to_digit(16) {
                Some(d) => {
                    self.code = self.code << 4 | d;
                    self.open -= 1;
                    if self.open > 1 {
                        return Raw::Nothing;
                    }
                    self.open = 0;
                    Raw::Byte(u8::try_from(self.code).unwrap_or(0xff))
                }
                None => {
                    self.open = 0;
                    self.read(b)
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(mode: Mode, s: &[u8]) -> Vec<Vec<u8>> {
        let (mut d, mut out) = (Decoder::new(mode), Out::default());
        d.reset(&mut out);
        d.push(s, |i| i as u64 + 1, &mut out);
        assert_eq!(out.bytes.len(), out.ends.len());
        assert!(out.ends.windows(2).all(|w| w[0] < w[1]));
        let mut cuts = out.starts.clone();
        cuts.push(out.bytes.len());
        cuts.windows(2).map(|w| out.bytes[w[0]..w[1]].to_vec()).filter(|t| !t.is_empty()).collect()
    }

    #[test]
    fn runs() {
        let d = |s: &str| decode(Mode::Run, s.as_bytes());
        let php = b"<?php system(1);".to_vec();
        assert_eq!(d("PD9waHAgc3lzdGVtKDEpOw=="), [php.clone()]);
        assert_eq!(d("x('PD9waHAgc3lzdGVtKDEpOw==')"), [php.clone()]);
        // each from where it begins; a word is none
        assert_eq!(d("a word, PD9waHAgc3lzdGVtKDEpOw and PD9waHAgc3lzdGVtKDEpOw"), [php.clone(), php.clone()]);
        assert_eq!(d("PD9waHAgc3lzdG"), Vec::<Vec<u8>>::new());
        // folded lines, whole groups or not
        assert_eq!(d("PD9waHAg\r\nc3lzdGVt\nKDEpOw"), [php]);
        assert_eq!(d("PD9waHAgc\n3lzdGVtKDEpOw"), Vec::<Vec<u8>>::new());
        // the URL's alphabet
        assert_eq!(d("-_-_-_-_-_-_-_-_"), d("+/+/+/+/+/+/+/+/"));
    }

    #[test]
    fn as_php() {
        let d = |s: &str| decode(Mode::Php, s.as_bytes());
        let php = b"<?php system(1);".to_vec();
        for s in ["PD9waHAgc3lzdGVtKDEpOw==", "P.D9!wa=HAg c3-lz\0dGV_tKDEpOw", "=PD9waHAgc3lzdGVtKDEpOw"] {
            assert_eq!(d(s), [php.clone()], "{s}");
        }
        assert_eq!(d("PD9w"), [b"<?p".to_vec()]);
    }

    #[test]
    fn escapes() {
        let read = |s: &str| {
            let mut e = Escapes::default();
            let mut out = Vec::new();
            for &b in s.as_bytes() {
                match e.read(b) {
                    Raw::Nothing => {}
                    Raw::Byte(b) => out.push(b),
                    Raw::Quote => out.push(b'|'),
                }
            }
            String::from_utf8_lossy(&out).into_owned()
        };
        assert_eq!(read(r#"{"a":"b\/c\n\u002b\u002Bd\"e"}"#), "{|a|:|b/c\n++d\"e|}");
        assert_eq!(read(r#"\u00"x"#), "|x");
        assert_eq!(read(r"a\\u002b"), r"a\u002b");
    }
}
