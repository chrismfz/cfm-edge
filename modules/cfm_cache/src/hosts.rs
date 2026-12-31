//! A list of hosts and nothing about them: the sites that offer HTTP/3 (CFM's `internal/webdetector/edge_http3.go`).
//!
//! ```text
//! CFMHTTP31 <content number> <written, Unix seconds> <SHA-256>
//! h <host, or *. and one>
//! end <how many hosts>
//! ```
//!
//! The checksum is over `<content number> <written>\n` and the rest of the file. A line this build does not know is left
//! out: it can only be a site that is not on the list.

use crate::policy::{file, normal_host, number, HOST_MAX};
use std::collections::HashSet;

#[derive(Debug, Default)]
pub struct Hosts {
    seq: u64,
    written: i64,
    exact: HashSet<Vec<u8>>,
    /// each with the dot that its `*` stands before
    wild: Vec<Vec<u8>>,
    left_out: usize,
}

impl Hosts {
    /// Checks a whole file. `sha256` is the caller's.
    pub fn open(b: &[u8], sha256: impl Fn(&[u8]) -> Option<[u8; 32]>) -> Result<Hosts, String> {
        let (seq, written, rows) = file(b, "CFMHTTP31", "not a list of hosts", sha256)?;
        let mut x = Hosts { seq, written, ..Default::default() };
        let mut rows: Vec<&[u8]> = rows.strip_suffix(b"\n").ok_or("cut short")?.split(|&c| c == b'\n').collect();
        let end = rows.pop().and_then(|l| core::str::from_utf8(l.strip_prefix(b"end ")?).ok()).and_then(number);
        if end != Some(rows.len() as u64) {
            return Err("the end is not where it should be".into());
        }
        for row in rows {
            let name = row.strip_prefix(b"h ").unwrap_or_default();
            let (wild, plain) = match name.strip_prefix(b"*") {
                Some(rest) => (true, rest.strip_prefix(b".").unwrap_or_default()),
                None => (false, name),
            };
            let fits = |c: &u8| c.is_ascii_graphic() && !c.is_ascii_uppercase() && !b"*?/\\".contains(c);
            if plain.is_empty() || name.len() > HOST_MAX || !plain.iter().all(fits) {
                x.left_out += 1;
            } else if wild {
                x.wild.push(name[1..].to_vec());
            } else {
                x.exact.insert(name.to_vec());
            }
        }
        Ok(x)
    }

    /// Is it on the list? `host` as nginx has it (`$host`).
    pub fn has(&self, host: &[u8]) -> bool {
        if host.is_empty() || self.is_empty() {
            return false;
        }
        let host = normal_host(host);
        self.exact.contains(&host) || self.wild.iter().any(|end| host.ends_with(end))
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wild.is_empty()
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn written(&self) -> i64 {
        self.written
    }

    /// The hosts, those with a `*`, and the lines left out.
    pub fn counts(&self) -> [usize; 3] {
        [self.exact.len(), self.wild.len(), self.left_out]
    }
}
