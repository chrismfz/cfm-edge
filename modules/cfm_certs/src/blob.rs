//! The index as one flat byte blob, for shared memory: written once by the
//! loader, read by every worker without a pointer in it (offsets only), so a
//! worker never follows an address another process wrote.
//!
//! Layout, every integer u32 little-endian:
//!
//! ```text
//! 0   magic "CFMCERT1"
//! 8   total_len
//! 12  version_off, version_len
//! 20  n_exact, exact_tab_off
//! 28  n_wild,  wild_tab_off
//! 36  n_pairs, pair_tab_off
//! 44  (header end)
//! name table: n × { name_off, name_len, pair }      sorted, strictly ascending
//! pair table: n × { cert_off, cert_len, key_off, key_len }
//! data: names, version and PEMs
//! ```
//!
//! [`BlobView::open`] checks all of it (every range in bounds, every pair
//! index in range, each name table strictly sorted), and a lookup still
//! reads only through `get`: a blob that is corrupt in a way the check
//! missed gives a wrong answer or none, never a crash.
//! [`BlobView::open_trusted`] is its O(1) part only (header, `total_len`,
//! the version and the tables' bounds), for a blob a full `open` already
//! passed (ngx_cfm's lookup on a generation its process found good); `open`
//! is `open_trusted` plus the per-entry loops, so the two give the same view
//! by construction, and the fuzz target checks that `open_trusted` never
//! panics on any bytes and that both answer as the index the blob decodes
//! to.

use std::collections::HashMap;

use crate::index::{lookup_order, Index, Pair};

pub const MAGIC: &[u8; 8] = b"CFMCERT1";
const HDR: usize = 44;
const NAME_REC: usize = 12;
const PAIR_REC: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobError {
    TooLarge,
    BadMagic,
    Truncated,
    OutOfBounds(&'static str),
    Unsorted(&'static str),
}

fn put(v: &mut [u8], at: usize, x: u32) {
    if let Some(s) = v.get_mut(at..at + 4) {
        s.copy_from_slice(&x.to_le_bytes());
    }
}

fn u32_of(n: usize) -> Result<u32, BlobError> {
    u32::try_from(n).map_err(|_| BlobError::TooLarge)
}

fn sorted_names<'a>(
    m: &'a HashMap<Vec<u8>, Pair>,
    ids: &mut HashMap<&'a Pair, u32>,
    pairs: &mut Vec<&'a Pair>,
) -> Result<Vec<(Vec<u8>, u32)>, BlobError> {
    // names sorted first, then pair ids in that order (exact before wild):
    // the same index always writes the same bytes, whatever the map's order
    let mut names: Vec<(&'a Vec<u8>, &'a Pair)> = m.iter().collect();
    names.sort_by(|a, b| a.0.cmp(b.0));
    let mut v: Vec<(Vec<u8>, u32)> = Vec::with_capacity(m.len());
    for (k, p) in names {
        let id = match ids.get(p) {
            Some(id) => *id,
            None => {
                let id = u32_of(pairs.len())?;
                pairs.push(p);
                ids.insert(p, id);
                id
            }
        };
        v.push((k.clone(), id));
    }
    Ok(v)
}

/// Writes the index as a blob. Fails only past 4 GiB.
pub fn encode(ix: &Index) -> Result<Vec<u8>, BlobError> {
    // pairs deduplicated: one certificate often covers a host and its www
    let mut pair_ids: HashMap<&Pair, u32> = HashMap::new();
    let mut pairs: Vec<&Pair> = Vec::new();
    let exact = sorted_names(&ix.exact, &mut pair_ids, &mut pairs)?;
    let wild = sorted_names(&ix.wild, &mut pair_ids, &mut pairs)?;

    let exact_tab = HDR;
    let wild_tab = exact_tab + exact.len() * NAME_REC;
    let pair_tab = wild_tab + wild.len() * NAME_REC;
    let data = pair_tab + pairs.len() * PAIR_REC;
    let mut out = vec![0u8; data];
    let push = |out: &mut Vec<u8>, b: &[u8]| -> Result<(u32, u32), BlobError> {
        let off = u32_of(out.len())?;
        out.extend_from_slice(b);
        u32_of(out.len())?;
        Ok((off, u32_of(b.len())?))
    };

    let (vo, vl) = push(&mut out, ix.version.as_bytes())?;
    for (tab, list) in [(exact_tab, &exact), (wild_tab, &wild)] {
        for (i, (name, id)) in list.iter().enumerate() {
            let (o, l) = push(&mut out, name)?;
            let at = tab + i * NAME_REC;
            put(&mut out, at, o);
            put(&mut out, at + 4, l);
            put(&mut out, at + 8, *id);
        }
    }
    for (i, p) in pairs.iter().enumerate() {
        let (co, cl) = push(&mut out, p.cert_pem.as_bytes())?;
        let (ko, kl) = push(&mut out, p.key_pem.as_bytes())?;
        let at = pair_tab + i * PAIR_REC;
        put(&mut out, at, co);
        put(&mut out, at + 4, cl);
        put(&mut out, at + 8, ko);
        put(&mut out, at + 12, kl);
    }
    let total = u32_of(out.len())?;
    out[..8].copy_from_slice(MAGIC);
    put(&mut out, 8, total);
    put(&mut out, 12, vo);
    put(&mut out, 16, vl);
    put(&mut out, 20, u32_of(exact.len())?);
    put(&mut out, 24, u32_of(exact_tab)?);
    put(&mut out, 28, u32_of(wild.len())?);
    put(&mut out, 32, u32_of(wild_tab)?);
    put(&mut out, 36, u32_of(pairs.len())?);
    put(&mut out, 40, u32_of(pair_tab)?);
    Ok(out)
}

/// A checked, read-only view of a blob.
#[derive(Clone, Copy, Debug)]
pub struct BlobView<'a> {
    b: &'a [u8],
    n_exact: usize,
    exact_tab: usize,
    n_wild: usize,
    wild_tab: usize,
    n_pairs: usize,
    pair_tab: usize,
}

fn rd(b: &[u8], at: usize) -> Option<usize> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

fn range(b: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    b.get(off..off.checked_add(len)?)
}

impl<'a> BlobView<'a> {
    pub fn open(b: &'a [u8]) -> Result<BlobView<'a>, BlobError> {
        let v = Self::open_trusted(b)?;
        let r = |at| rd(b, at).ok_or(BlobError::Truncated);
        for i in 0..v.n_pairs {
            let at = v.pair_tab + i * PAIR_REC;
            let ok = range(b, r(at)?, r(at + 4)?).is_some()
                && range(b, r(at + 8)?, r(at + 12)?).is_some();
            if !ok {
                return Err(BlobError::OutOfBounds("pair"));
            }
        }
        for (tab, n, what) in [
            (v.exact_tab, v.n_exact, "exact"),
            (v.wild_tab, v.n_wild, "wild"),
        ] {
            let mut prev: Option<&[u8]> = None;
            for i in 0..n {
                let at = tab + i * NAME_REC;
                let name = range(b, r(at)?, r(at + 4)?).ok_or(BlobError::OutOfBounds(what))?;
                if r(at + 8)? >= v.n_pairs {
                    return Err(BlobError::OutOfBounds(what));
                }
                if let Some(p) = prev {
                    if p >= name {
                        return Err(BlobError::Unsorted(what));
                    }
                }
                prev = Some(name);
            }
        }
        Ok(v)
    }

    /// The O(1) part of [`open`](Self::open): the header, `total_len`, the
    /// version's range and the three tables' bounds, not the per-entry
    /// loops (every pair's ranges, each name's range and pair, the sort).
    /// For a blob a full `open` already passed (ngx_cfm's lookup trusts a
    /// generation its process found good, ROADMAP §4 3b): every read still
    /// goes through `get`, so on any other bytes it answers wrongly or not
    /// at all, never out of bounds (the fuzz target checks both: no panic,
    /// and the same answers as `open` wherever `open` succeeds).
    pub fn open_trusted(b: &'a [u8]) -> Result<BlobView<'a>, BlobError> {
        if b.len() < HDR {
            return Err(BlobError::Truncated);
        }
        if b.get(..8) != Some(&MAGIC[..]) {
            return Err(BlobError::BadMagic);
        }
        let r = |at| rd(b, at).ok_or(BlobError::Truncated);
        let total = r(8)?;
        if total != b.len() {
            return Err(BlobError::OutOfBounds("total_len"));
        }
        range(b, r(12)?, r(16)?).ok_or(BlobError::OutOfBounds("version"))?;
        let v = BlobView {
            b,
            n_exact: r(20)?,
            exact_tab: r(24)?,
            n_wild: r(28)?,
            wild_tab: r(32)?,
            n_pairs: r(36)?,
            pair_tab: r(40)?,
        };
        let tab_ok = |off: usize, n: usize, rec: usize| {
            n.checked_mul(rec).and_then(|l| range(b, off, l)).is_some()
        };
        if !tab_ok(v.exact_tab, v.n_exact, NAME_REC)
            || !tab_ok(v.wild_tab, v.n_wild, NAME_REC)
            || !tab_ok(v.pair_tab, v.n_pairs, PAIR_REC)
        {
            return Err(BlobError::OutOfBounds("table"));
        }
        Ok(v)
    }

    pub fn version(&self) -> &'a [u8] {
        let v = (|| range(self.b, rd(self.b, 12)?, rd(self.b, 16)?))();
        v.unwrap_or(&[])
    }

    pub fn n_exact(&self) -> usize {
        self.n_exact
    }

    pub fn n_wild(&self) -> usize {
        self.n_wild
    }

    pub fn n_pairs(&self) -> usize {
        self.n_pairs
    }

    fn name_at(&self, tab: usize, i: usize) -> Option<(&'a [u8], usize)> {
        let at = tab + i * NAME_REC;
        Some((
            range(self.b, rd(self.b, at)?, rd(self.b, at + 4)?)?,
            rd(self.b, at + 8)?,
        ))
    }

    fn find(&self, tab: usize, n: usize, key: &[u8]) -> Option<usize> {
        self.find_entry(tab, n, key).map(|(_, p)| p)
    }

    /// The entry stored under `key` in a table: its name (the blob's own
    /// bytes) and pair.
    fn find_entry(&self, tab: usize, n: usize, key: &[u8]) -> Option<(&'a [u8], usize)> {
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (name, pair) = self.name_at(tab, mid)?;
            match name.cmp(key) {
                std::cmp::Ordering::Equal => return Some((name, pair)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// `(cert_pem, key_pem)` of pair `i`.
    pub fn pair(&self, i: usize) -> Option<(&'a [u8], &'a [u8])> {
        if i >= self.n_pairs {
            return None;
        }
        let at = self.pair_tab + i * PAIR_REC;
        let b = self.b;
        Some((
            range(b, rd(b, at)?, rd(b, at + 4)?)?,
            range(b, rd(b, at + 8)?, rd(b, at + 12)?)?,
        ))
    }

    /// The index of the pair served for this SNI; the same answer as
    /// [`Index::lookup`] on the index the blob was written from.
    pub fn lookup_id(&self, raw_sni: &[u8]) -> Option<usize> {
        let (exact, wild) = lookup_order(raw_sni)?;
        if let Some(p) = self.find(self.exact_tab, self.n_exact, &exact) {
            return Some(p);
        }
        wild.iter()
            .find_map(|s| self.find(self.wild_tab, self.n_wild, s))
    }

    /// What [`lookup_id`](Self::lookup_id) matched: whether it is a
    /// wildcard, the entry's name as stored (the exact name, or the
    /// wildcard's suffix without `*.`), and its pair. The same entry
    /// `lookup_id` gives, in the same order (exact, then the longest
    /// wildcard suffix).
    pub fn lookup_match(&self, raw_sni: &[u8]) -> Option<(bool, &'a [u8], usize)> {
        let (exact, wild) = lookup_order(raw_sni)?;
        if let Some((name, p)) = self.find_entry(self.exact_tab, self.n_exact, &exact) {
            return Some((false, name, p));
        }
        wild.iter().find_map(|s| {
            self.find_entry(self.wild_tab, self.n_wild, s)
                .map(|(name, p)| (true, name, p))
        })
    }

    pub fn lookup(&self, raw_sni: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.pair(self.lookup_id(raw_sni)?)
    }

    /// The pair stored under exactly this name (already normalised) in the
    /// exact table, or the wildcard table when `wild`: no SNI rules (that is
    /// [`lookup`](Self::lookup)). For the loader's `keep_old`, which takes a
    /// refused name's pair from the current blob without copying the rest.
    pub fn get(&self, wild: bool, name: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
        let (tab, n) = if wild {
            (self.wild_tab, self.n_wild)
        } else {
            (self.exact_tab, self.n_exact)
        };
        self.pair(self.find(tab, n, name)?)
    }

    /// Every exact and wildcard name with its pair, in blob order: what the
    /// self-check walks.
    pub fn names(&self) -> impl Iterator<Item = (bool, &'a [u8], usize)> + '_ {
        let ex = (0..self.n_exact)
            .filter_map(move |i| self.name_at(self.exact_tab, i).map(|(n, p)| (false, n, p)));
        let wi = (0..self.n_wild)
            .filter_map(move |i| self.name_at(self.wild_tab, i).map(|(n, p)| (true, n, p)));
        ex.chain(wi)
    }
}
