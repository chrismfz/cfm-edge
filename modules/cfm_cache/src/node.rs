//! The node's switches that a request's way needs (CFM's `internal/webdetector/edge_node.go`; NATIVE-FLOW.md, step 5.4).
//!
//! ```text
//! CFMNODE1 <content number> <written, Unix seconds> <SHA-256>
//! s <switch> <number>
//! t <one of the WAF's test addresses>
//! p <waf|policy|decision> <off|logonly|enforce>    the panel ports' PANEL_WAF_MODE and its two; not there: enforce
//! w on                     what the node sets for its WAF is in this file, by the next lines; the rest is as it ships
//! w <setting> <value>      one that the node has otherwise (`cfm_flow`'s settings.rs, `cfm_waf`'s judge; a rule's mode by its number)
//! end <how many lines>
//! ```
//!
//! The checksum is over `<content number> <written>\n` and the rest of the file. A line this build does not know, or a switch
//! that is not there, may be something a request must not pass without: then the file is not [`Node::whole`], and requests are
//! `cfm.lua`'s.

use crate::policy::{file, number};
use core::net::IpAddr;

/// The longest that a clearance may be good: what CFM takes at the most, 30 days.
const LIFE_MAX: u64 = 30 * 86_400;

#[derive(Debug, Default)]
pub struct Node {
    seq: u64,
    written: i64,
    /// a cleared client's cookie is made anew (`CHALLENGE_COOKIE_REFRESH`)
    refresh: Option<bool>,
    /// seconds that a clearance is good
    life: Option<u32>,
    /// the pages of a cleared client are counted (`POST_CLEARANCE_CADENCE`)
    cadence: Option<bool>,
    /// client policies (`FP_POLICY`)
    policies: Option<bool>,
    /// `SITE_CACHE`, `MICRO_CACHE_ENFORCE`
    cache: Option<bool>,
    pages: Option<bool>,
    tests: Vec<IpAddr>,
    /// in the order of [`PANEL`]
    panel: [Option<&'static str>; 3],
    /// the daemon says what the node sets for its WAF
    waf: bool,
    own: Vec<(String, String)>,
    unknown: usize,
}

const PANEL: [&str; 3] = ["waf", "policy", "decision"];
const PANEL_MODES: [&str; 3] = ["off", "logonly", "enforce"];

/// All of them, from a file that has them all.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Switches {
    pub refresh: bool,
    pub life: u32,
    pub cadence: bool,
    pub policies: bool,
    pub cache: bool,
    pub pages: bool,
}

impl Node {
    /// Checks a whole file. `sha256` is the caller's.
    pub fn open(b: &[u8], sha256: impl Fn(&[u8]) -> Option<[u8; 32]>) -> Result<Node, String> {
        let (seq, written, rows) = file(b, "CFMNODE1", "not a node's switches", sha256)?;
        let mut x = Node { seq, written, ..Default::default() };
        let rows = core::str::from_utf8(rows).map_err(|_| "not a text")?;
        let mut rows: Vec<&str> = rows.strip_suffix('\n').ok_or("cut short")?.split('\n').collect();
        let end = rows.pop().and_then(|l| l.strip_prefix("end ")).and_then(number);
        if end != Some(rows.len() as u64) {
            return Err("the end is not where it should be".into());
        }
        for row in rows {
            if !x.take(row) {
                x.unknown += 1;
            }
        }
        Ok(x)
    }

    fn take(&mut self, row: &str) -> bool {
        let mut words = row.split(' ');
        match (words.next(), words.next(), words.next(), words.next()) {
            (Some("t"), Some(ip), None, _) => ip.parse::<IpAddr>().map(|ip| self.tests.push(ip.to_canonical())).is_ok(),
            (Some("p"), Some(name), Some(mode), None) => {
                let (at, mode) = (PANEL.iter().position(|p| *p == name), PANEL_MODES.iter().find(|m| **m == mode));
                // (twice is once too many)
                at.zip(mode).is_some_and(|(at, mode)| self.panel[at].replace(mode).is_none())
            }
            (Some("w"), Some("on"), None, _) => !core::mem::replace(&mut self.waf, true),
            // (which names there are, and which values, the WAF's own readers know. Twice is once too many)
            (Some("w"), Some(name), Some(value), None) if !name.is_empty() && !value.is_empty() && name.len() <= 64 && self.own.iter().all(|(n, _)| n != name) => {
                self.own.push((name.into(), value.into()));
                true
            }
            (Some("s"), Some("cookie_life"), Some(n), None) => match number(n) {
                Some(n) if (1..=LIFE_MAX).contains(&n) && self.life.is_none() => {
                    self.life = Some(n as u32);
                    true
                }
                _ => false,
            },
            (Some("s"), Some(name), Some(n @ ("0" | "1")), None) => {
                let to = match name {
                    "cookie_refresh" => &mut self.refresh,
                    "cadence" => &mut self.cadence,
                    "policies" => &mut self.policies,
                    "site_cache" => &mut self.cache,
                    "micro_cache" => &mut self.pages,
                    _ => return false,
                };
                // (twice is once too many)
                to.replace(n == "1").is_none()
            }
            _ => false,
        }
    }

    /// None: the file has not all of them, or something that this build does not know.
    pub fn whole(&self) -> Option<Switches> {
        if self.unknown > 0 {
            return None;
        }
        Some(Switches {
            refresh: self.refresh?,
            life: self.life?,
            cadence: self.cadence?,
            policies: self.policies?,
            cache: self.cache?,
            pages: self.pages?,
        })
    }

    /// What the daemon has for the panel ports: of their WAF, a fingerprint's policy and its own decision. None: nothing but the usual.
    pub fn panel(&self) -> [Option<&'static str>; 3] {
        self.panel
    }

    /// What the node sets for its WAF, name by name; None: this file's daemon does not say, and the Lua knows it.
    pub fn waf(&self) -> Option<&[(String, String)]> {
        self.waf.then_some(&self.own)
    }

    /// Client policies (`FP_POLICY`); None: the file does not say.
    pub fn policies(&self) -> Option<bool> {
        self.policies
    }

    /// A clearance's life in seconds, and whether its cookie is made anew; None: the file does not say.
    pub fn clearance(&self) -> Option<(u32, bool)> {
        self.life.zip(self.refresh)
    }

    /// Is it one of the WAF's test addresses?
    pub fn tests(&self, ip: IpAddr) -> bool {
        !self.tests.is_empty() && self.tests.contains(&ip.to_canonical())
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn written(&self) -> i64 {
        self.written
    }

    /// The test addresses, and the lines that this build does not know.
    pub fn counts(&self) -> [usize; 2] {
        [self.tests.len(), self.unknown]
    }
}
