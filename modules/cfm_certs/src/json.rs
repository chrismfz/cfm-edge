//! A strict reader for the one JSON document this crate reads: the cfm
//! daemon's sslcollector dump (`/var/lib/cfm/sslcollector/dump.json`, the
//! same file the edge's Lua `sslcollector.lua` loads at a worker's start).
//!
//! It keeps what the Lua reads and skips everything else:
//! - top level: `version` / `Version` (string), `complete` (only a literal
//!   `true` counts, as the Lua's `data.complete ~= true`), `generated_at`,
//!   `exact` / `Exact` and `wild` / `Wild` (arrays of objects);
//! - an `exact` entry: `host` / `Host`; a `wild` entry: `suffix` / `Suffix`;
//!   both: the certificate from `cert_pem`, else `cert`, else `CertPEM`, and
//!   the key from `key_pem`, else `key`, else `KeyPEM` (the Lua's `or` chain).
//!
//! A repeated key keeps its last value (lua-cjson does the same). A field the
//! Lua reads that is not a string (a number, `null`) is taken as absent.
//!
//! Strict on purpose: any syntax error, an entry that is not an object,
//! invalid UTF-8, a lone surrogate, a control character in a string, or a
//! limit passed rejects the whole document. A rejected dump changes nothing
//! (the caller keeps what it had), so stricter than lua-cjson is safe; looser
//! would not be. Nothing here panics: every byte is read with `get`, and
//! every limit is checked before it is passed.

use std::fmt;

/// Bounds on what one document may hold. The defaults are far above the
/// fleet's largest dump (titan, 2026-12-16: 20 MB, 3 420 exact + 83 wild).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_input: usize,
    pub max_entries: usize,
    pub max_string: usize,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input: 512 << 20,
            max_entries: 1_000_000,
            max_string: 1 << 20,
            max_depth: 32,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The input is larger than `max_input`.
    TooLarge,
    /// More than `max_entries` entries in `exact` and `wild` together.
    TooManyEntries,
    /// A string longer than `max_string` bytes once decoded.
    StringTooLong,
    /// Nesting deeper than `max_depth`.
    TooDeep,
    /// Malformed input at the byte offset given.
    Syntax(usize, &'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => write!(f, "input too large"),
            Error::TooManyEntries => write!(f, "too many entries"),
            Error::StringTooLong => write!(f, "string too long"),
            Error::TooDeep => write!(f, "nesting too deep"),
            Error::Syntax(at, what) => write!(f, "syntax error at byte {at}: {what}"),
        }
    }
}

/// One `exact` or `wild` entry as the daemon wrote it (the name is raw, not
/// normalised yet).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: Option<String>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dump {
    pub version: String,
    pub complete: bool,
    pub generated_at: Option<String>,
    pub exact: Vec<Entry>,
    pub wild: Vec<Entry>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Exact,
    Wild,
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    lim: Limits,
    entries: usize,
}

/// Reads a dump. See the module comment for what is kept.
pub fn parse_dump(input: &[u8], lim: Limits) -> Result<Dump, Error> {
    if input.len() > lim.max_input {
        return Err(Error::TooLarge);
    }
    let mut p = Parser {
        b: input,
        i: 0,
        lim,
        entries: 0,
    };
    p.ws();
    let dump = p.top()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(p.err("trailing data"));
    }
    Ok(dump)
}

impl<'a> Parser<'a> {
    fn err(&self, what: &'static str) -> Error {
        Error::Syntax(self.i, what)
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }

    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, c: u8, what: &'static str) -> Result<(), Error> {
        if self.bump() == Some(c) {
            Ok(())
        } else {
            Err(Error::Syntax(self.i.saturating_sub(1), what))
        }
    }

    fn literal(&mut self, word: &'static [u8]) -> Result<(), Error> {
        let end = self
            .i
            .checked_add(word.len())
            .ok_or(self.err("bad literal"))?;
        if self.b.get(self.i..end) == Some(word) {
            self.i = end;
            Ok(())
        } else {
            Err(self.err("bad literal"))
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self.bump().ok_or(self.err("short \\u escape"))?;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(self.err("bad \\u escape")),
            };
            v = (v << 4) | u32::from(d);
        }
        Ok(v)
    }

    /// A string, decoded. The opening quote is the current byte.
    fn string(&mut self) -> Result<String, Error> {
        self.expect(b'"', "expected a string")?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.bump().ok_or(self.err("unterminated string"))?;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.bump().ok_or(self.err("unterminated escape"))?;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                // a high surrogate must be followed by a low one
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(self.err("lone high surrogate"));
                                }
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(self.err("bad low surrogate"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(self.err("lone low surrogate"));
                            } else {
                                hi
                            };
                            let ch = char::from_u32(cp).ok_or(self.err("bad code point"))?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(self.err("bad escape")),
                    }
                }
                0x00..=0x1f => return Err(self.err("control character in string")),
                _ => out.push(c),
            }
            if out.len() > self.lim.max_string {
                return Err(Error::StringTooLong);
            }
        }
        String::from_utf8(out).map_err(|_| self.err("invalid UTF-8 in string"))
    }

    fn number(&mut self) -> Result<(), Error> {
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.bump() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(self.err("bad number")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.bump(), Some(b'0'..=b'9')) {
                return Err(self.err("bad fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !matches!(self.bump(), Some(b'0'..=b'9')) {
                return Err(self.err("bad exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        Ok(())
    }

    /// Skips any value, checking its syntax. The current byte starts it.
    fn skip_value(&mut self, depth: usize) -> Result<(), Error> {
        if depth > self.lim.max_depth {
            return Err(Error::TooDeep);
        }
        match self.peek() {
            Some(b'"') => self.string().map(|_| ()),
            Some(b'{') => {
                self.i += 1;
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.ws();
                    self.string()?;
                    self.ws();
                    self.expect(b':', "expected ':'")?;
                    self.ws();
                    self.skip_value(depth + 1)?;
                    self.ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b'}') => return Ok(()),
                        _ => return Err(self.err("expected ',' or '}'")),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.ws();
                    self.skip_value(depth + 1)?;
                    self.ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b']') => return Ok(()),
                        _ => return Err(self.err("expected ',' or ']'")),
                    }
                }
            }
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            _ => Err(self.err("expected a value")),
        }
    }

    /// A string if the value is one, else `None` with the value skipped.
    fn string_or_skip(&mut self, depth: usize) -> Result<Option<String>, Error> {
        if self.peek() == Some(b'"') {
            self.string().map(Some)
        } else {
            self.skip_value(depth).map(|_| None)
        }
    }

    fn top(&mut self) -> Result<Dump, Error> {
        let mut d = Dump::default();
        // version / Version and exact / Exact: the Lua reads the lower-case
        // name first (`data.version or data.Version`)
        let mut version_lc: Option<String> = None;
        let mut version_uc: Option<String> = None;
        let mut exact_lc: Option<Vec<Entry>> = None;
        let mut exact_uc: Option<Vec<Entry>> = None;
        let mut wild_lc: Option<Vec<Entry>> = None;
        let mut wild_uc: Option<Vec<Entry>> = None;

        self.expect(b'{', "expected '{'")?;
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(d);
        }
        loop {
            self.ws();
            let key = self.string()?;
            self.ws();
            self.expect(b':', "expected ':'")?;
            self.ws();
            match key.as_str() {
                "version" => version_lc = self.string_or_skip(1)?,
                "Version" => version_uc = self.string_or_skip(1)?,
                "complete" => {
                    d.complete = if self.peek() == Some(b't') {
                        self.literal(b"true")?;
                        true
                    } else {
                        self.skip_value(1)?;
                        false
                    }
                }
                "generated_at" => d.generated_at = self.string_or_skip(1)?,
                "exact" => exact_lc = Some(self.entries(Kind::Exact)?),
                "Exact" => exact_uc = Some(self.entries(Kind::Exact)?),
                "wild" => wild_lc = Some(self.entries(Kind::Wild)?),
                "Wild" => wild_uc = Some(self.entries(Kind::Wild)?),
                _ => self.skip_value(1)?,
            }
            self.ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
        d.version = version_lc.or(version_uc).unwrap_or_default();
        d.exact = exact_lc.or(exact_uc).unwrap_or_default();
        d.wild = wild_lc.or(wild_uc).unwrap_or_default();
        Ok(d)
    }

    /// An array of entries. A value that is not an array is skipped (the Lua
    /// would read it as no entries); an element that is not an object
    /// rejects the document (the Lua's ingest would throw).
    fn entries(&mut self, kind: Kind) -> Result<Vec<Entry>, Error> {
        let mut out = Vec::new();
        if self.peek() != Some(b'[') {
            self.skip_value(1)?;
            return Ok(out);
        }
        self.i += 1;
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(out);
        }
        loop {
            self.ws();
            self.entries += 1;
            if self.entries > self.lim.max_entries {
                return Err(Error::TooManyEntries);
            }
            out.push(self.entry(kind)?);
            self.ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(out),
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn entry(&mut self, kind: Kind) -> Result<Entry, Error> {
        // the Lua's `or` chains, first name wins: [lower, other, Upper]
        let mut name: [Option<String>; 2] = [None, None];
        let mut cert: [Option<String>; 3] = [None, None, None];
        let mut key: [Option<String>; 3] = [None, None, None];
        self.expect(b'{', "an entry must be an object")?;
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
        } else {
            loop {
                self.ws();
                let k = self.string()?;
                self.ws();
                self.expect(b':', "expected ':'")?;
                self.ws();
                let slot: Option<&mut Option<String>> = match (kind, k.as_str()) {
                    (Kind::Exact, "host") | (Kind::Wild, "suffix") => Some(&mut name[0]),
                    (Kind::Exact, "Host") | (Kind::Wild, "Suffix") => Some(&mut name[1]),
                    (_, "cert_pem") => Some(&mut cert[0]),
                    (_, "cert") => Some(&mut cert[1]),
                    (_, "CertPEM") => Some(&mut cert[2]),
                    (_, "key_pem") => Some(&mut key[0]),
                    (_, "key") => Some(&mut key[1]),
                    (_, "KeyPEM") => Some(&mut key[2]),
                    _ => None,
                };
                match slot {
                    Some(s) => *s = self.string_or_skip(3)?,
                    None => self.skip_value(3)?,
                }
                self.ws();
                match self.bump() {
                    Some(b',') => continue,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}'")),
                }
            }
        }
        let first = |v: &mut [Option<String>]| v.iter_mut().find_map(|s| s.take());
        Ok(Entry {
            name: first(&mut name),
            cert_pem: first(&mut cert),
            key_pem: first(&mut key),
        })
    }
}
