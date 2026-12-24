//! cfm-geo: the country and ASN of an address, from the one flat table the
//! cfm daemon builds (`/var/lib/cfm/edge-geo.bin`; NATIVE-GEO.md).
//!
//! The layout is specified at the top of CFM's `internal/edgegeo/table.go`,
//! whose `Decode` lists what a loader must check: [`Check`] is that list,
//! [`View::lookup`] its `Lookup`. One rule is the caller's, because this crate
//! has no SHA-256: the checksum ([`SUM`] says where it is).
//!
//! Pure Rust, no dependency, no `unsafe`, no panic on any input: `ngx_cfm`
//! (`cfm_geo_table`) is its only user, and `fuzz/` runs every entry point.

#![forbid(unsafe_code)]

use core::ops::Range;

pub const MAGIC: &[u8; 8] = b"CFMGEO01";
/// The header's length; the first section starts here.
pub const HEADER: usize = 512;
/// The file's SHA-256, made with these bytes zero.
pub const SUM: Range<usize> = 40..72;

const DB: usize = 72;
const DB_LEN: usize = 80;
const PREFIX: usize = 232;
const PREFIX_LEN: usize = 24;
const MAX_PREFIXES: usize = 8;
/// A count of the builder's own (its divided /64s), not the reader's
const BUILDERS: Range<usize> = 424..428;

/// A prefix' fields.
const COUNTRY: u8 = 1;
const ASN: u8 = 2;

/// What is known of one field of an address. The two that are not a value
/// are kept apart: a database that is absent has no opinion of any address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field<T> {
    /// the table has no database for it
    NotReported,
    /// looked up: the database has no record
    NoRecord,
    Value(T),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub country: Field<[u8; 2]>,
    pub asn: Field<u32>,
}

/// Which file a field came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Database {
    /// 0 absent, 1 MaxMind, 2 IPLocate
    pub kind: u8,
    /// its own build time, Unix seconds
    pub build: u64,
}

impl Database {
    pub fn name(&self) -> &'static str {
        match self.kind {
            1 => "MaxMind",
            2 => "IPLocate",
            _ => "absent",
        }
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

fn zero(b: &[u8]) -> bool {
    b.iter().all(|&c| c == 0)
}

/// Where each section is, from the counts in the header.
#[derive(Clone, Copy, Debug)]
struct Sections {
    n6: usize,
    n4: usize,
    np: usize,
    nx: usize,
    start4: usize,
    val6: usize,
    val4: usize,
    pairs: usize,
    end: usize,
}

impl Sections {
    fn of(b: &[u8]) -> Option<Sections> {
        let n = |at| u32_at(b, at).map(|x| x as usize);
        let (n6, n4, np, nx) = (n(24)?, n(28)?, n(32)?, n(36)?);
        // counts of 32 bits: no sum here comes near 2^64, and a usize is
        // that on the two architectures the module builds for; checked all
        // the same
        let start4 = HEADER.checked_add(n6.checked_mul(8)?)?;
        let val6 = start4.checked_add(n4.checked_mul(4)?)?;
        let val4 = val6.checked_add(n6.checked_mul(4)?)?;
        let pairs = val4.checked_add(n4.checked_mul(4)?)?;
        let end = pairs.checked_add(np.checked_mul(8)?)?;
        Some(Sections { n6, n4, np, nx, start4, val6, val4, pairs, end })
    }
}

/// The table's sizes, for a log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub ipv4: usize,
    pub ipv6: usize,
    pub pairs: usize,
}

/// A table's bytes. Opening it costs nothing and checks only that the
/// sections are inside: the caller opens what a [`Check`] passed. On any
/// other bytes a lookup answers wrongly or not at all; it never reads out of
/// bounds and never panics.
#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    b: &'a [u8],
    s: Sections,
}

impl<'a> View<'a> {
    pub fn open(b: &'a [u8]) -> Option<View<'a>> {
        let s = Sections::of(b)?;
        (s.end <= b.len()).then_some(View { b, s })
    }

    pub fn counts(&self) -> Counts {
        Counts { ipv4: self.s.n4, ipv6: self.s.n6, pairs: self.s.np }
    }

    pub fn country(&self) -> Database {
        self.database(0)
    }

    pub fn asn(&self) -> Database {
        self.database(1)
    }

    fn database(&self, i: usize) -> Database {
        let at = DB + i * DB_LEN;
        Database {
            kind: self.b.get(at).copied().unwrap_or(0),
            build: u64_at(self.b, at + 8).unwrap_or(0),
        }
    }

    /// The last of `n` starts at or below `key`, all of them ascending.
    fn find<T: PartialOrd>(n: usize, key: T, at: impl Fn(usize) -> Option<T>) -> Option<usize> {
        let (mut lo, mut hi) = (0, n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if at(mid)? <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo.checked_sub(1)
    }

    fn pair(&self, vals: usize, i: usize) -> Option<([u8; 2], u32)> {
        let p = self.s.pairs + 8 * (u32_at(self.b, vals + 4 * i)? as usize);
        let cc = self.b.get(p..p + 2)?;
        Some(([cc[0], cc[1]], u32_at(self.b, p + 4)?))
    }

    fn at4(&self, a: u32) -> Option<([u8; 2], u32)> {
        let i = Self::find(self.s.n4, a, |i| u32_at(self.b, self.s.start4 + 4 * i))?;
        self.pair(self.s.val4, i)
    }

    fn at6(&self, hi: u64) -> Option<([u8; 2], u32)> {
        let i = Self::find(self.s.n6, hi, |i| u64_at(self.b, HEADER + 8 * i))?;
        self.pair(self.s.val6, i)
    }

    /// An IPv4 address, its four bytes as a number (`1.2.3.4` = 0x01020304).
    pub fn lookup4(&self, a: u32) -> Option<Answer> {
        Some(self.answer(self.at4(a)?))
    }

    /// An IPv6 address, one of `::ffff:0:0/96` included. None: these are not
    /// a table's bytes.
    pub fn lookup6(&self, ip: &[u8; 16]) -> Option<Answer> {
        let a = u128::from_be_bytes(*ip);
        if a >> 32 == 0xffff {
            return self.lookup4(a as u32);
        }
        let mut p = self.at6((a >> 64) as u64)?;
        for i in 0..self.s.nx.min(MAX_PREFIXES) {
            let h = self.b.get(PREFIX + i * PREFIX_LEN..)?.get(..PREFIX_LEN)?;
            let (net, bits) = prefix(h)?;
            if bits == 0 || bits > 96 || (a ^ net) >> (128 - u32::from(bits)) != 0 {
                continue;
            }
            let q = self.at4((a >> (96 - u32::from(bits))) as u32)?;
            if h[17] & COUNTRY != 0 {
                p.0 = q.0;
            }
            if h[17] & ASN != 0 {
                p.1 = q.1;
            }
        }
        Some(self.answer(p))
    }

    fn answer(&self, (cc, asn): ([u8; 2], u32)) -> Answer {
        fn field<T: PartialEq>(there: bool, v: T, none: T) -> Field<T> {
            match there {
                false => Field::NotReported,
                true if v == none => Field::NoRecord,
                true => Field::Value(v),
            }
        }
        Answer {
            country: field(self.country().kind != 0, cc, [0, 0]),
            asn: field(self.asn().kind != 0, asn, 0),
        }
    }
}

/// A prefix' address and length, from its 24 bytes.
fn prefix(h: &[u8]) -> Option<(u128, u8)> {
    Some((u128::from_be_bytes(h.get(..16)?.try_into().ok()?), *h.get(16)?))
}

/// Checks a whole file, a part at a time: every rule of the layout but the
/// checksum. A step looks at no more than the entries it is allowed, so a
/// worker that serves requests can put the rest off.
#[derive(Debug)]
pub struct Check {
    s: Sections,
    /// the databases that are there, as a prefix' fields
    there: u8,
    part: Part,
    i: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Start6,
    Start4,
    Val6,
    Val4,
    Pairs,
    Done,
}

impl Check {
    /// The header's rules, `len` being the file's length.
    pub fn header(b: &[u8], len: u64) -> Result<Check, String> {
        if b.len() < HEADER || b[..8] != MAGIC[..] {
            return Err("not a CFMGEO01 table".into());
        }
        if u32_at(b, 8) != Some(HEADER as u32) {
            return Err("unknown header".into());
        }
        let s = Sections::of(b).ok_or("impossible counts")?;
        if u64_at(b, 16) != Some(s.end as u64) || len != s.end as u64 {
            return Err(format!("{len} bytes, the header's counts need {}", s.end));
        }
        if s.n6 == 0 || s.n4 == 0 || s.np == 0 || s.nx > MAX_PREFIXES {
            return Err("impossible counts".into());
        }
        let mut there = 0;
        for (i, bit) in [COUNTRY, ASN].into_iter().enumerate() {
            let h = &b[DB + i * DB_LEN..][..DB_LEN];
            if h[0] > 2 || !zero(&h[1..8]) || (h[0] == 0 && !zero(h)) {
                return Err(format!("database {i}"));
            }
            if h[0] != 0 {
                there |= bit;
            }
        }
        if there == 0 {
            return Err("no database".into());
        }
        if !zero(&b[PREFIX + s.nx * PREFIX_LEN..BUILDERS.start]) || !zero(&b[BUILDERS.end..HEADER]) {
            return Err("unknown data in the header".into());
        }
        let mut last = None;
        for i in 0..s.nx {
            let h = &b[PREFIX + i * PREFIX_LEN..][..PREFIX_LEN];
            let this = prefix(h);
            let ok = this.is_some_and(|(net, bits)| {
                (1..=96).contains(&bits) && net << bits == 0 && h[17] != 0 && h[17] & !there == 0
            });
            if !ok || !zero(&h[18..]) || last >= this {
                return Err(format!("prefix {i}"));
            }
            last = this;
        }
        Ok(Check { s, there, part: Part::Start6, i: 0 })
    }

    /// Checks at most `budget` more entries of the same bytes. `Ok(true)`:
    /// the whole table is good.
    pub fn step(&mut self, b: &[u8], budget: usize) -> Result<bool, String> {
        let s = self.s;
        if b.len() != s.end {
            return Err("its length changed".into());
        }
        let mut left = budget;
        while self.part != Part::Done {
            let (n, next) = match self.part {
                Part::Start6 => (s.n6, Part::Start4),
                Part::Start4 => (s.n4, Part::Val6),
                Part::Val6 => (s.n6, Part::Val4),
                Part::Val4 => (s.n4, Part::Pairs),
                Part::Pairs | Part::Done => (s.np, Part::Done),
            };
            let to = n.min(self.i.saturating_add(left));
            for i in self.i..to {
                if !self.good(b, i).unwrap_or(false) {
                    return Err(match self.part {
                        Part::Start6 => format!("IPv6 range {i} is out of order"),
                        Part::Start4 => format!("IPv4 range {i} is out of order"),
                        Part::Val6 => format!("IPv6 range {i} names no pair"),
                        Part::Val4 => format!("IPv4 range {i} names no pair"),
                        Part::Pairs | Part::Done => format!("pair {i}"),
                    });
                }
            }
            left -= to - self.i;
            self.i = to;
            if to < n {
                return Ok(false);
            }
            (self.part, self.i) = (next, 0);
        }
        Ok(true)
    }

    fn good(&self, b: &[u8], i: usize) -> Option<bool> {
        let s = self.s;
        // both lists start at 0 and ascend strictly
        fn next<T: PartialOrd + Default>(this: T, last: Option<T>) -> bool {
            last.map_or(this == T::default(), |l| l < this)
        }
        let before = |at: usize, size: usize| (i > 0).then(|| at + size * (i - 1));
        Some(match self.part {
            Part::Start6 => {
                next(u64_at(b, HEADER + 8 * i)?, before(HEADER, 8).and_then(|p| u64_at(b, p)))
            }
            Part::Start4 => {
                next(u32_at(b, s.start4 + 4 * i)?, before(s.start4, 4).and_then(|p| u32_at(b, p)))
            }
            Part::Val6 => (u32_at(b, s.val6 + 4 * i)? as usize) < s.np,
            Part::Val4 => (u32_at(b, s.val4 + 4 * i)? as usize) < s.np,
            Part::Pairs | Part::Done => {
                let h = b.get(s.pairs + 8 * i..)?.get(..8)?;
                let cc = &h[..2];
                zero(&h[2..4])
                    && (zero(cc)
                        || self.there & COUNTRY != 0 && cc.iter().all(u8::is_ascii_uppercase))
                    && (zero(&h[4..]) || self.there & ASN != 0)
            }
        })
    }
}
