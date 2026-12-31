//! The policies: a text file the cfm daemon writes (CFM's `internal/webdetector/edge_cache.go`).
//!
//! ```text
//! CFMCACHE1 <content number> <written, Unix seconds> <SHA-256>
//! h <host> <version> <static files: 0 or 1> <page lifetime in s, or -> <strict: 0 or 1>
//! a <a cookie of a session, for the host above>
//! t <a tracking cookie, or the start of one and *>
//! o <how long after that a page's old copy may still be given while a new one is fetched, in s>
//! v <the version of its pages, when that is another than the host's>
//! r 1 (WooCommerce's "recently viewed" cookie keeps no page out)
//! m 1 (only a trial: its pages are judged by the line above, and none is ever stored)
//! p <version> <a path that was purged, %XX for a byte that is not plain, or the start of one and *>
//! end <how many hosts>
//! ```
//!
//! The checksum is over `<content number> <written>\n` and the rest of the file. A host is a
//! name, or `*.` and one: the longest that fits counts, and a host of its own before any. A host
//! with neither tier is one that opted out. **A line for a host that starts with another letter
//! is from a newer daemon: that host then caches nothing**, for the line may be a limit. So does one
//! with a name that cannot be one.

use std::collections::HashMap;

/// A site's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// part of the key: a purge of the whole site is another one ([`Policy::version_of`])
    pub version: u64,
    /// static files are cached
    pub asset: bool,
    /// pages are, for this long; 0: the daemon was given no time
    pub page: Option<u64>,
    /// and an old copy for this long after, while a new one is fetched
    pub old: u64,
    pub strict: bool,
    /// a trial: [`crate::page`] says what would keep a page out, and never yes
    pub trial: bool,
    /// `woocommerce_recently_viewed` is ignored
    pub viewed: bool,
    /// the pages' version, 0: the host's
    pages: u64,
    /// names in the form of [`crate::key`]
    pub(crate) auth: Vec<Vec<u8>>,
    pub(crate) tracking: Vec<Vec<u8>>,
    pub(crate) tracking_starts: Vec<Vec<u8>>,
    /// what was purged apart: the path, whether all that starts with it, the version since
    purged: Vec<(Vec<u8>, bool, u64)>,
}

impl Policy {
    /// The version of a path (`$uri`): the site's, or that of the last purge it was in. Versions
    /// only go up, all sites' together, so the greatest is the last.
    pub fn version_of(&self, path: &[u8]) -> u64 {
        let of = |(p, starts, v): &(Vec<u8>, bool, u64)| (p == path || *starts && path.starts_with(p)).then_some(*v);
        self.purged.iter().filter_map(of).fold(self.version, u64::max)
    }

    /// The same of a page: a site's pages may have been purged without its static files.
    pub fn page_version_of(&self, path: &[u8]) -> u64 {
        self.version_of(path).max(self.pages)
    }
}

/// `%XX` read; None for a half one.
pub(crate) fn path(s: &[u8]) -> Option<Vec<u8>> {
    let hex = |c: &u8| (*c as char).to_digit(16).map(|d| d as u8);
    let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
    while let Some(&c) = s.get(i) {
        if c == b'%' {
            out.push(hex(s.get(i + 1)?)? << 4 | hex(s.get(i + 2)?)?);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Some(out)
}

#[derive(Debug, Default)]
pub struct Policies {
    seq: u64,
    written: i64,
    hosts: HashMap<Vec<u8>, Policy>,
    /// the lengths there are of what follows a `*`, longest first
    wild: Vec<usize>,
    /// hosts with a line this build does not know
    frozen: usize,
}

pub(crate) const HOST_MAX: usize = 255;
const NAME_MAX: usize = 256;

/// A host in CFM's one form: lower case, without its last dot and its port.
pub fn normal_host(h: &[u8]) -> Vec<u8> {
    let h = h.strip_suffix(b".").unwrap_or(h);
    let end = if h.first() == Some(&b'[') { h.iter().position(|&c| c == b']').map(|i| i + 1) } else { h.iter().position(|&c| c == b':') };
    h[..end.unwrap_or(h.len())].to_ascii_lowercase()
}

pub(crate) fn number(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).then(|| s.parse().ok())?
}

fn flag(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn hex(sum: &[u8; 32]) -> String {
    sum.iter().map(|b| format!("{b:02x}")).collect()
}

/// The first line of a file of the daemon's, `<magic> <content number> <written> <SHA-256>`, held to the rest: the two
/// numbers, and that rest. `what`: what it is not, when it is not one.
pub(crate) fn file<'a>(b: &'a [u8], magic: &str, what: &str, sha256: impl Fn(&[u8]) -> Option<[u8; 32]>) -> Result<(u64, i64, &'a [u8]), String> {
    let nl = b.iter().take(256).position(|&c| c == b'\n').ok_or(what)?;
    let head = core::str::from_utf8(&b[..nl]).ok().and_then(|h| h.strip_prefix(magic)?.strip_prefix(' ')).ok_or(what)?;
    let (about, sum) = head.rsplit_once(' ').ok_or("a damaged first line")?;
    let (seq, written) = about.split_once(' ').ok_or("a damaged first line")?;
    let rest = &b[nl + 1..];
    let whole = [about.as_bytes(), b"\n", rest].concat();
    if hex(&sha256(&whole).ok_or("SHA-256 failed")?) != sum {
        return Err("damaged: the checksum does not match".into());
    }
    let written = number(written).and_then(|n| i64::try_from(n).ok()).ok_or("no time")?;
    Ok((number(seq).ok_or("no content number")?, written, rest))
}

impl Policies {
    /// Checks a whole file. `sha256` is the caller's.
    pub fn open(b: &[u8], sha256: impl Fn(&[u8]) -> Option<[u8; 32]>) -> Result<Policies, String> {
        let (seq, written, rest) = file(b, "CFMCACHE1", "not a cache policy file", sha256)?;
        let mut p = Policies { seq, written, ..Default::default() };
        // the names of cookies are bytes, not all of them UTF-8
        let mut lines = rest.strip_suffix(b"\n").ok_or("cut short")?.split(|&c| c == b'\n').enumerate().peekable();
        let mut ended = false;
        while let Some((n, line)) = lines.next() {
            let bad = |why: &str| format!("line {}: {why}", n + 2);
            if let Some(count) = line.strip_prefix(b"end ") {
                let count = core::str::from_utf8(count).ok().and_then(number);
                if lines.peek().is_some() || count != Some(p.hosts.len() as u64) {
                    return Err(bad("the end is not where it should be"));
                }
                ended = true;
                break;
            }
            let (host, mut policy) = host_line(line).ok_or_else(|| bad("not a host's"))?;
            let mut known = true;
            while let Some(&(n, line)) = lines.peek() {
                let bad = |why: &str| format!("line {}: {why}", n + 2);
                let (kind, name) = match line {
                    [b'h', b' ', ..] | [b'e', b'n', b'd', b' ', ..] => break,
                    [k @ b'a'..=b'z', b' ', name @ ..] => (*k, name),
                    _ => return Err(bad("not one of a host's")),
                };
                lines.next();
                match kind {
                    b'a' | b't' if name.is_empty() || name.len() > NAME_MAX => known = false,
                    b'a' => policy.auth.push(crate::key(name)),
                    b't' => match name.strip_suffix(b"*") {
                        Some(s) if s.len() >= 3 && crate::plain(s) => policy.tracking_starts.push(s.to_vec()),
                        None if crate::plain(name) => policy.tracking.push(name.to_vec()),
                        _ => known = false,
                    },
                    b'o' | b'v' => match core::str::from_utf8(name).ok().and_then(number) {
                        Some(n) if kind == b'o' => policy.old = n.min(86400),
                        Some(n) => policy.pages = n,
                        None => known = false,
                    },
                    b'm' if name == b"1" => policy.trial = true,
                    b'r' if name == b"1" => policy.viewed = true,
                    b'p' => match purged(name) {
                        Some(p) => policy.purged.push(p),
                        None => known = false,
                    },
                    _ => known = false,
                }
            }
            if !known {
                p.frozen += 1;
                policy = Policy { version: policy.version, ..Default::default() };
            }
            if let Some(after) = host.strip_prefix(b"*") {
                if !p.wild.contains(&after.len()) {
                    p.wild.push(after.len());
                }
            }
            if p.hosts.insert(host, policy).is_some() {
                return Err(bad("a host that was there before"));
            }
        }
        if !ended {
            return Err("cut short: no end".into());
        }
        p.wild.sort_unstable_by(|a, b| b.cmp(a));
        Ok(p)
    }

    /// The policy of a request's host.
    pub fn of(&self, host: &[u8]) -> Option<&Policy> {
        if self.hosts.is_empty() {
            return None;
        }
        let h = normal_host(host);
        self.hosts.get(&h).or_else(|| {
            let ends = self.wild.iter().filter_map(|&n| h.get(h.len().checked_sub(n)?..));
            ends.filter_map(|end| self.hosts.get(&[b"*", end].concat())).next()
        })
    }

    /// The policy with this version, its site's or a path's: the one an answer's request was let in
    /// by.
    pub fn version(&self, v: u64) -> Option<&Policy> {
        self.hosts.values().find(|p| p.version == v || p.pages == v && v != 0 || p.purged.iter().any(|q| q.2 == v))
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// When the daemon wrote the file, Unix seconds.
    pub fn written(&self) -> i64 {
        self.written
    }

    /// Hosts with static files cached, with pages, with neither, those of them for a line
    /// this build does not know, those whose pages are on trial, and those that ignore the "recently viewed" cookie.
    pub fn counts(&self) -> [usize; 6] {
        let n = |f: fn(&Policy) -> bool| self.hosts.values().filter(|p| f(p)).count();
        [n(|p| p.asset), n(|p| p.page.is_some() && !p.trial), n(|p| !p.asset && p.page.is_none()), self.frozen, n(|p| p.trial), n(|p| p.viewed)]
    }
}

/// `<version> <path>`
fn purged(line: &[u8]) -> Option<(Vec<u8>, bool, u64)> {
    let at = line.iter().position(|&c| c == b' ')?;
    let version = number(core::str::from_utf8(&line[..at]).ok()?)?;
    let raw = &line[at + 1..];
    let (raw, starts) = raw.strip_suffix(b"*").map_or((raw, false), |r| (r, true));
    path(raw).filter(|p| p.first() == Some(&b'/')).map(|p| (p, starts, version))
}

fn host_line(line: &[u8]) -> Option<(Vec<u8>, Policy)> {
    let line = core::str::from_utf8(line.strip_prefix(b"h ")?).ok()?;
    let mut f = line.split(' ');
    let (host, version, asset, page, strict) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    let name = host.strip_prefix("*.").unwrap_or(host).as_bytes();
    let ok = !name.is_empty() && name.len() <= HOST_MAX && name.iter().all(|&c| c > b' ' && c != 127 && !b"*?[".contains(&c));
    if !ok || f.next().is_some() || normal_host(host.as_bytes()) != host.as_bytes() {
        return None;
    }
    let page = if page == "-" { None } else { Some(number(page)?) };
    Some((host.into(), Policy { version: number(version)?, asset: flag(asset)?, page, strict: flag(strict)?, ..Default::default() }))
}
