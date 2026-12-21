//! The name → certificate index, with the edge Lua's semantics exactly
//! (`configs/lua/sslcollector.lua` in CFM: `normalize_name`, the ingest's
//! `ingest_one`, `M.set_cert`). The lookup fixture
//! (`tests/fixtures/lookup.txt`) pins them; the Lua runs the same file.

use std::collections::HashMap;

use crate::json::{Dump, Entry};

/// C-locale `isspace`, which is what Lua's `%s` is under nginx.
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The Lua's `normalize_name`: ASCII lower case (Lua's `lower` in the C
/// locale), whitespace trimmed at both ends, then ONE trailing dot removed.
/// On bytes: an SNI is not promised to be UTF-8.
pub fn normalize_name(s: &[u8]) -> Vec<u8> {
    let start = s.iter().position(|&b| !is_c_space(b)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&b| !is_c_space(b))
        .map_or(start, |i| i + 1);
    let mut out: Vec<u8> = s.get(start..end).unwrap_or(&[]).to_ascii_lowercase();
    if out.last() == Some(&b'.') {
        out.pop();
    }
    out
}

/// A certificate and its key, PEM, as the daemon sent them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// The cheap shape check the shadow loader makes on a PEM pair: a
/// certificate block and a private-key block. It is NOT a parse: the Lua's
/// `store_pair` parses with OpenSSL and counts a pair it cannot read as a
/// failure, so a pair that passes here and fails there is a known, logged
/// difference of the shadow (phase 3b turns each pair into certificate objects,
/// and a pair that does not parse falls back to the Lua's store).
pub fn pem_shape_ok(p: &Pair) -> bool {
    p.cert_pem.contains("-----BEGIN CERTIFICATE-----")
        && p.key_pem.contains("-----BEGIN ")
        && p.key_pem.contains("PRIVATE KEY-----")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildStats {
    /// Entries stored (a repeated name counts each time, as the Lua's `okN`).
    pub ok: usize,
    /// Entries skipped: an empty name, a missing PEM, or a PEM without the
    /// expected blocks.
    pub fail: usize,
}

/// The normalised names of the entries a build skipped although they had a
/// name (a missing PEM, or one failing [`pem_shape_ok`]): the Lua's
/// `keep_old` keeps the current pair for each ([`Index::keep_old`]). An
/// entry with an empty name has nothing to keep and is not listed. The Lua
/// also refuses (and keeps the old pair for) a pair OpenSSL cannot parse,
/// such as an encrypted key; this shape check does not see that.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failed {
    pub exact: Vec<Vec<u8>>,
    pub wild: Vec<Vec<u8>>,
}

impl Failed {
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wild.is_empty()
    }
}

/// The index: `exact` and `wild` keyed by the normalised name, the last
/// entry for a name winning (the Lua writes `next_store[key]` in order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    pub version: String,
    pub exact: HashMap<Vec<u8>, Pair>,
    pub wild: HashMap<Vec<u8>, Pair>,
}

/// The longest SNI a lookup answers. OpenSSL refuses a longer host_name
/// in a ClientHello (TLSEXT_MAXLEN_host_name), so set_cert never sees one;
/// the cap also bounds a lookup's work on a name of any length (a stored
/// name is limited only by the JSON reader's 1 MiB a string).
pub const SNI_MAX: usize = 255;

impl Index {
    pub fn build(d: &Dump) -> (Index, BuildStats) {
        let mut ix = Index {
            version: d.version.clone(),
            ..Index::default()
        };
        let mut st = BuildStats::default();
        for e in &d.exact {
            add(&mut ix.exact, e, &mut st);
        }
        for e in &d.wild {
            add(&mut ix.wild, e, &mut st);
        }
        (ix, st)
    }

    /// As [`Index::build`], taking the dump's strings instead of copying
    /// them: the loader holds one copy of each PEM, not two.
    pub fn build_owned(d: Dump) -> (Index, BuildStats) {
        let (ix, st, _) = Index::build_owned_failed(d);
        (ix, st)
    }

    /// As [`Index::build_owned`], with the names of the entries it skipped
    /// ([`Failed`]).
    pub fn build_owned_failed(d: Dump) -> (Index, BuildStats, Failed) {
        let mut ix = Index {
            version: d.version,
            ..Index::default()
        };
        let mut st = BuildStats::default();
        let mut failed = Failed::default();
        for e in d.exact {
            add_owned(&mut ix.exact, e, &mut st, &mut failed.exact);
        }
        for e in d.wild {
            add_owned(&mut ix.wild, e, &mut st, &mut failed.wild);
        }
        (ix, st, failed)
    }

    /// As [`Index::build_owned_failed`], with a further check on every entry
    /// that passes the shape check (the loader's OpenSSL parse, `parse=on`),
    /// in the dump's order, as the Lua's `store_pair` refuses entry by entry.
    /// The index returned is still the shape check's alone (what the daemon's
    /// blob must equal); [`Checked`] says how the check changes it: a name
    /// whose last shape-good entry fails the check takes the last entry
    /// before it that passed both (the Lua: a later failure keeps nothing
    /// over a good one), or, with none, is refused (`Checked::apply` lists it
    /// for keep_old). `refused` counts the entries the check refused.
    pub fn build_owned_checked(d: Dump, check: &mut dyn FnMut(&Pair) -> bool) -> (Index, BuildStats, Failed, Checked) {
        let mut ix = Index {
            version: d.version,
            ..Index::default()
        };
        let mut st = BuildStats::default();
        let mut failed = Failed::default();
        let mut ck = Checked::default();
        for e in d.exact {
            add_checked(&mut ix.exact, &mut ck.exact, e, &mut st, &mut failed.exact, &mut ck.refused, check);
        }
        for e in d.wild {
            add_checked(&mut ix.wild, &mut ck.wild, e, &mut st, &mut failed.wild, &mut ck.refused, check);
        }
        (ix, st, failed, ck)
    }

    /// The Lua's `keep_old`: a name of `failed` that no entry of this index
    /// holds keeps the pair `current` holds for it (the same kind, exact or
    /// wild), rather than going to nginx's default certificate. A name an
    /// entry of the same dump does hold keeps that entry, whichever came
    /// first (in the Lua a later good entry replaces the kept pair, and a
    /// later failure keeps nothing over a good one). Returns the names kept.
    pub fn keep_old(&mut self, failed: &Failed, current: &Index) -> Vec<Vec<u8>> {
        let mut kept = Vec::new();
        for (mine, theirs, names) in [
            (&mut self.exact, &current.exact, &failed.exact),
            (&mut self.wild, &current.wild, &failed.wild),
        ] {
            for n in names {
                if mine.contains_key(n) {
                    continue;
                }
                if let Some(p) = theirs.get(n) {
                    mine.insert(n.clone(), p.clone());
                    kept.push(n.clone());
                }
            }
        }
        kept
    }

    /// [`Index::keep_old`] from a blob (the loader's current half): only
    /// the kept pairs are copied, never the rest of the blob, and only those
    /// `accept` takes (the loader's parse, `parse=on`: a pair loaded before it
    /// is not kept if it does not parse).
    pub fn keep_old_from_blob(
        &mut self,
        failed: &Failed,
        current: &crate::blob::BlobView<'_>,
        accept: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Vec<Vec<u8>> {
        let mut kept = Vec::new();
        for (wild, mine, names) in [
            (false, &mut self.exact, &failed.exact),
            (true, &mut self.wild, &failed.wild),
        ] {
            for n in names {
                if mine.contains_key(n) {
                    continue;
                }
                if let Some((c, k)) = current.get(wild, n) {
                    if !accept(c, k) {
                        continue;
                    }
                    mine.insert(
                        n.clone(),
                        Pair {
                            cert_pem: String::from_utf8_lossy(c).into_owned(),
                            key_pem: String::from_utf8_lossy(k).into_owned(),
                        },
                    );
                    kept.push(n.clone());
                }
            }
        }
        kept
    }

    /// The index a blob holds (for merging an incomplete dump into it).
    pub fn from_blob(v: &crate::blob::BlobView<'_>) -> Index {
        let mut ix = Index {
            version: String::from_utf8_lossy(v.version()).into_owned(),
            ..Index::default()
        };
        for (wild, name, pair) in v.names() {
            if let Some((c, k)) = v.pair(pair) {
                let p = Pair {
                    cert_pem: String::from_utf8_lossy(c).into_owned(),
                    key_pem: String::from_utf8_lossy(k).into_owned(),
                };
                if wild {
                    ix.wild.insert(name.to_vec(), p);
                } else {
                    ix.exact.insert(name.to_vec(), p);
                }
            }
        }
        ix
    }

    /// The Lua's `merge_incomplete`: every entry of `newer` over this
    /// index, nothing of this index removed, the version `newer`'s.
    pub fn merge(&mut self, newer: Index) {
        self.version = newer.version;
        self.exact.extend(newer.exact);
        self.wild.extend(newer.wild);
    }

    /// The pair the edge serves for this SNI, or `None` (nginx's default
    /// certificate). Exact first, then the longest wildcard suffix that still
    /// holds a dot: `a.b.example.com` tries `b.example.com`, then
    /// `example.com`, never `com`.
    pub fn lookup(&self, raw_sni: &[u8]) -> Option<&Pair> {
        let (exact, wild) = lookup_order(raw_sni)?;
        if let Some(p) = self.exact.get(&exact) {
            return Some(p);
        }
        wild.into_iter().find_map(|s| self.wild.get(s.as_slice()))
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.wild.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// How a check after the shape check changes an index
/// ([`Index::build_owned_checked`]): per name whose last shape-good entry
/// failed it, the last entry before it that passed (`Some`), or none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked {
    pub exact: HashMap<Vec<u8>, Option<Pair>>,
    pub wild: HashMap<Vec<u8>, Option<Pair>>,
    /// entries the check refused
    pub refused: usize,
}

impl Checked {
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wild.is_empty()
    }

    /// Applies the check to `ix`: a name takes its last passing entry, or is
    /// removed and returned (for keep_old), exact and wild apart, sorted.
    pub fn apply(self, ix: &mut Index) -> Failed {
        let mut refused = Failed::default();
        for (map, over, out) in [
            (&mut ix.exact, self.exact, &mut refused.exact),
            (&mut ix.wild, self.wild, &mut refused.wild),
        ] {
            for (n, p) in over {
                match p {
                    Some(p) => {
                        map.insert(n, p);
                    }
                    None => {
                        map.remove(&n);
                        out.push(n);
                    }
                }
            }
            out.sort();
        }
        refused
    }
}

fn add_checked(
    map: &mut HashMap<Vec<u8>, Pair>,
    over: &mut HashMap<Vec<u8>, Option<Pair>>,
    e: Entry,
    st: &mut BuildStats,
    failed: &mut Vec<Vec<u8>>,
    refused: &mut usize,
    check: &mut dyn FnMut(&Pair) -> bool,
) {
    let name = normalize_name(e.name.as_deref().unwrap_or("").as_bytes());
    match (name.is_empty(), e.cert_pem, e.key_pem) {
        (false, Some(cert_pem), Some(key_pem)) => {
            let p = Pair { cert_pem, key_pem };
            if !pem_shape_ok(&p) {
                st.fail += 1;
                failed.push(name);
                return;
            }
            st.ok += 1;
            if check(&p) {
                // the last entry passes: no change to the shape index
                over.remove(&name);
            } else {
                *refused += 1;
                // what the name had before this entry, if it passed: an
                // earlier override stands, else the map's pair (which passed,
                // or it would have an override)
                if !over.contains_key(&name) {
                    over.insert(name.clone(), map.get(&name).cloned());
                }
            }
            map.insert(name, p);
        }
        (false, _, _) => {
            st.fail += 1;
            failed.push(name);
        }
        _ => st.fail += 1,
    }
}

fn add_owned(map: &mut HashMap<Vec<u8>, Pair>, e: Entry, st: &mut BuildStats, failed: &mut Vec<Vec<u8>>) {
    let name = normalize_name(e.name.as_deref().unwrap_or("").as_bytes());
    match (name.is_empty(), e.cert_pem, e.key_pem) {
        (false, Some(cert_pem), Some(key_pem)) => {
            let p = Pair { cert_pem, key_pem };
            if pem_shape_ok(&p) {
                map.insert(name, p);
                st.ok += 1;
            } else {
                st.fail += 1;
                failed.push(name);
            }
        }
        (false, _, _) => {
            st.fail += 1;
            failed.push(name);
        }
        _ => st.fail += 1,
    }
}

fn add(map: &mut HashMap<Vec<u8>, Pair>, e: &Entry, st: &mut BuildStats) {
    let name = normalize_name(e.name.as_deref().unwrap_or("").as_bytes());
    match (name.is_empty(), &e.cert_pem, &e.key_pem) {
        (false, Some(c), Some(k)) => {
            let p = Pair {
                cert_pem: c.clone(),
                key_pem: k.clone(),
            };
            if pem_shape_ok(&p) {
                map.insert(name, p);
                st.ok += 1;
            } else {
                st.fail += 1;
            }
        }
        _ => st.fail += 1,
    }
}

/// The names `set_cert` asks for, in order: the normalised SNI (exact), then
/// each wildcard suffix candidate. `None` for an empty raw SNI (the Lua
/// returns before it normalises) and for one over [`SNI_MAX`].
pub fn lookup_order(raw_sni: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    if raw_sni.is_empty() || raw_sni.len() > SNI_MAX {
        return None;
    }
    let sni = normalize_name(raw_sni);
    let mut wild = Vec::new();
    let mut tmp: &[u8] = &sni;
    while let Some(dot) = tmp.iter().position(|&b| b == b'.') {
        tmp = tmp.get(dot + 1..).unwrap_or(&[]);
        if tmp.contains(&b'.') {
            wild.push(tmp.to_vec());
        }
    }
    Some((sni, wild))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize() {
        assert_eq!(normalize_name(b"  WWW.Example.COM. \t"), b"www.example.com");
        assert_eq!(normalize_name(b"a.."), b"a.");
        assert_eq!(normalize_name(b"."), b"");
        assert_eq!(normalize_name(b"\x0b x \x0c"), b"x");
        // not C-locale space: kept
        assert_eq!(normalize_name(b"\xa0x"), b"\xa0x");
        // ASCII only: UTF-8 upper case is kept as is
        assert_eq!(normalize_name("ΑΒ.gr".as_bytes()), "ΑΒ.gr".as_bytes());
    }

    fn entry(n: &str, cert: Option<&str>) -> Entry {
        Entry {
            name: Some(n.into()),
            cert_pem: cert.map(|t| format!("-----BEGIN CERTIFICATE-----\n{t}\n-----END CERTIFICATE-----\n")),
            key_pem: Some("-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n".into()),
        }
    }

    // a certificate with no PEM block: fails the shape check
    fn raw(n: &str, cert: &str) -> Entry {
        Entry {
            cert_pem: Some(cert.into()),
            ..entry(n, Some("x"))
        }
    }

    // the Lua's keep_old: a failed name keeps the current pair, unless the
    // same dump holds a good entry for it (before or after the failure); a
    // name with no current pair keeps nothing; exact and wild apart
    #[test]
    fn keep_old() {
        let cur = Index::build_owned(Dump {
            exact: vec![entry("a.gr", Some("A")), entry("b.gr", Some("B")), entry("w.gr", Some("WE"))],
            wild: vec![entry("w.gr", Some("WW"))],
            ..Dump::default()
        })
        .0;
        let (mut ix, st, failed) = Index::build_owned_failed(Dump {
            exact: vec![
                entry("A.gr.", None),
                entry("b.gr", Some("B2")),
                raw("b.gr", "not a pem"),
                entry("c.gr", None),
                entry("", None),
            ],
            wild: vec![raw("w.gr", "bad")],
            ..Dump::default()
        });
        assert_eq!((st.ok, st.fail), (1, 5));
        assert_eq!(failed.exact, vec![b"a.gr".to_vec(), b"b.gr".to_vec(), b"c.gr".to_vec()]);
        assert_eq!(failed.wild, vec![b"w.gr".to_vec()]);
        let kept = ix.keep_old(&failed, &cur);
        assert_eq!(kept, vec![b"a.gr".to_vec(), b"w.gr".to_vec()]);
        assert!(ix.exact[&b"a.gr".to_vec()].cert_pem.contains("\nA\n"));
        assert!(ix.exact[&b"b.gr".to_vec()].cert_pem.contains("B2"));
        assert!(!ix.exact.contains_key(b"c.gr".as_slice()));
        // the wild failure keeps the wild pair, not the exact one of that name
        assert!(ix.wild[&b"w.gr".to_vec()].cert_pem.contains("WW"));
        assert!(!ix.exact.contains_key(b"w.gr".as_slice()));
    }

    // a failure BEFORE a good entry of the same name keeps nothing either
    // (the Lua's later good entry replaces the kept pair); the blob variant
    // keeps what the index variant keeps
    #[test]
    fn keep_old_order_and_blob() {
        let cur = Index::build_owned(Dump {
            exact: vec![entry("a.gr", Some("A")), entry("b.gr", Some("B"))],
            wild: vec![entry("w.gr", Some("WW"))],
            ..Dump::default()
        })
        .0;
        let blob = crate::blob::encode(&cur).unwrap();
        let v = crate::blob::BlobView::open(&blob).unwrap();
        let dump = Dump {
            exact: vec![raw("b.gr", "bad"), entry("b.gr", Some("B2")), entry("a.gr", None)],
            wild: vec![raw("w.gr", "bad")],
            ..Dump::default()
        };
        let (mut one, _, failed) = Index::build_owned_failed(dump.clone());
        let (mut two, _, _) = Index::build_owned_failed(dump);
        let k1 = one.keep_old(&failed, &cur);
        let k2 = two.keep_old_from_blob(&failed, &v, &mut |_, _| true);
        assert_eq!(k1, k2);
        assert_eq!(one, two);
        assert_eq!(k1, vec![b"a.gr".to_vec(), b"w.gr".to_vec()]);
        assert!(one.exact[&b"b.gr".to_vec()].cert_pem.contains("B2"));
        assert_eq!(v.get(false, b"w.gr"), None);
        assert!(v.get(true, b"w.gr").is_some());
    }

    // the check, entry by entry (the Lua's store_pair): a later failure keeps
    // the dump's earlier good entry; a failure with no good entry before it
    // is refused; a good entry after a failure wins; the shape index stays
    // what it was without the check
    #[test]
    fn checked_build() {
        let d = Dump {
            exact: vec![
                entry("a.gr", Some("A1")),
                entry("a.gr", Some("BAD")),
                entry("b.gr", Some("BAD")),
                entry("c.gr", Some("BAD")),
                entry("c.gr", Some("C2")),
                entry("d.gr", Some("D1")),
                entry("d.gr", Some("BAD")),
                entry("d.gr", Some("BAD")),
            ],
            wild: vec![entry("w.gr", Some("BAD"))],
            ..Dump::default()
        };
        let plain = Index::build_owned(d.clone()).0;
        let mut check = |p: &Pair| !p.cert_pem.contains("BAD");
        let (mut ix, st, failed, ck) = Index::build_owned_checked(d, &mut check);
        assert_eq!(ix, plain);
        assert_eq!((st.ok, st.fail, ck.refused), (9, 0, 6));
        assert!(failed.is_empty());
        let refused = ck.apply(&mut ix);
        assert_eq!(refused.exact, vec![b"b.gr".to_vec()]);
        assert_eq!(refused.wild, vec![b"w.gr".to_vec()]);
        assert!(ix.exact[&b"a.gr".to_vec()].cert_pem.contains("A1"));
        assert!(!ix.exact.contains_key(b"b.gr".as_slice()));
        assert!(ix.exact[&b"c.gr".to_vec()].cert_pem.contains("C2"));
        assert!(ix.exact[&b"d.gr".to_vec()].cert_pem.contains("D1"));
        assert!(ix.wild.is_empty());
    }

    #[test]
    fn order() {
        let (e, w) = lookup_order(b"A.b.Example.com.").unwrap();
        assert_eq!(e, b"a.b.example.com");
        assert_eq!(w, vec![b"b.example.com".to_vec(), b"example.com".to_vec()]);
        let (_, w) = lookup_order(b"a..b.c").unwrap();
        assert_eq!(w, vec![b".b.c".to_vec(), b"b.c".to_vec()]);
        assert!(lookup_order(b"").is_none());
        let (e, w) = lookup_order(b" ").unwrap();
        assert!(e.is_empty() && w.is_empty());
    }
}
