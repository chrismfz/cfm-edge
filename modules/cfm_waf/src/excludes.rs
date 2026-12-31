//! The WAF's excludes (NATIVE-WAF-EXCLUDES.md): the file the cfm daemon writes (CFM's
//! `internal/webdetector/edge_excludes.go`), and what it excludes for a request. How a value is read is
//! written once more in CFM's `waf_exclude_match.go`; `tests/excludes/` are its files.
//!
//! ```text
//! CFMEXCL1 <content number> <written, Unix seconds> <SHA-256>
//! e <host|path> <all|critical|rules|a mode> <until, Unix seconds, or 0> <how many r> <s> <c> <n> <the value>
//! r <a rule's number, for the entry above>
//! s <a host it is for, or a pattern>
//! c <a country it is for>
//! n <a network (ASN) it is for>
//! end <how many entries>
//! ```
//!
//! `rules`: its rules do not count. A mode (`logonly`, `challenge_v2`, `block`, ...): they do that instead of what
//! they do elsewhere; `logonly` without a rule is for all of them.
//!
//! The checksum is over `<content number> <written>\n` and the rest of the file. In a value and a host every
//! byte is `%XX` but `A-Z a-z 0-9 . _ ~ / - * ?`. **In doubt the rule runs**: an entry with a line this build
//! does not know, or one it cannot read, is left out, for that line may be a limit.

use crate::judge::Mode;
use crate::sha256;
use std::collections::{HashMap, HashSet};

/// What an entry switches off.
#[derive(Clone, Debug, PartialEq, Eq)]
enum What {
    All,
    Critical,
    /// None named: all of them, and only to log.
    Rules(Mode, Vec<u32>),
}

/// A value or a host of a scope, in lower case.
#[derive(Clone, Debug)]
struct Pattern {
    text: Vec<u8>,
    wild: bool,
}

#[derive(Clone, Debug)]
struct Entry {
    host: bool,
    what: What,
    /// Unix seconds; 0: no end
    until: i64,
    value: Pattern,
    /// with it only the hosts below, which may be none
    scoped: bool,
    exact: HashSet<Vec<u8>>,
    wild: Vec<Pattern>,
    countries: Vec<[u8; 2]>,
    networks: Vec<u32>,
}

/// Who asks: asked only for an entry that needs it.
pub trait Client {
    /// None: not known
    fn country(&mut self) -> Option<[u8; 2]>;
    fn network(&mut self) -> Option<u32>;
}

/// What is excluded for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// the whole WAF
    All,
    /// It runs; with `critical` only the kept families count. `rules`, sorted: what a rule does here, `Disabled`: it
    /// does not count; the number 0 is for those not named.
    Runs { critical: bool, rules: Vec<(u32, Mode)> },
}

#[derive(Debug, Default)]
pub struct Excludes {
    seq: u64,
    written: i64,
    /// the file after its first line (`renew`)
    body: Vec<u8>,
    entries: Vec<Entry>,
    /// Entries left out.
    left: usize,
    /// plain hosts, by name
    hosts: HashMap<Vec<u8>, Vec<u32>>,
    /// paths for some hosts, by each of those, where they are plain: a site's owner writes such ones, and all
    /// sites have the same folders
    sites: HashMap<Vec<u8>, Vec<u32>>,
    /// the other paths by their first folder, where that is plain
    paths: HashMap<Vec<u8>, Vec<u32>>,
    /// the others, compared one by one
    rest: Vec<u32>,
}

/// `s` in lower case letter by letter, bytes that are no UTF-8 as they are. Never `str::to_lowercase`: that
/// one looks at the letters around (a sigma at the end) and can make two of one.
pub fn lower(s: &[u8]) -> Vec<u8> {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let mut out = Vec::with_capacity(s.len());
    for part in s.utf8_chunks() {
        for c in part.valid().chars() {
            let mut l = c.to_lowercase();
            // (the one letter of which two are made, a capital I with a dot, is an i)
            let c = l.next().unwrap_or(c);
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        out.extend_from_slice(part.invalid());
    }
    out
}

/// How long the character at the start of `s` is; 1 for a byte that starts none.
fn width(s: &[u8]) -> usize {
    let n = match s[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return 1,
    };
    if s.get(..n).is_some_and(|c| core::str::from_utf8(c).is_ok()) { n } else { 1 }
}

/// One folder of a pattern: after a `*` that took too little, it takes one character more.
fn folder(pat: &[u8], s: &[u8]) -> bool {
    let (mut p, mut i, mut star) = (0, 0, None);
    while i < s.len() {
        match pat.get(p) {
            Some(b'*') => {
                star = Some((p, i));
                p += 1;
            }
            Some(b'?') => {
                p += 1;
                i += width(&s[i..]);
            }
            Some(c) if *c == s[i] => {
                p += 1;
                i += 1;
            }
            _ => {
                let Some((at, from)) = star else { return false };
                let from = from + width(&s[from..]);
                star = Some((at, from));
                (p, i) = (at + 1, from);
            }
        }
    }
    pat[p..].iter().all(|c| *c == b'*')
}

impl Pattern {
    fn new(v: &[u8]) -> Pattern {
        Pattern { text: lower(v), wild: v.iter().any(|c| b"*?".contains(c)) }
    }

    /// The whole of `s`, in lower case, is this one.
    fn is(&self, s: &[u8]) -> bool {
        if !self.wild {
            return self.text == s;
        }
        let (mut a, mut b) = (self.text.split(|c| *c == b'/'), s.split(|c| *c == b'/'));
        loop {
            match (a.next(), b.next()) {
                (None, None) => return true,
                (Some(p), Some(s)) if folder(p, s) => {}
                _ => return false,
            }
        }
    }

    /// An entry on this value takes `s`: a host and what is under it, or a path and what is.
    fn takes(&self, host: bool, s: &[u8]) -> bool {
        if self.is(s) {
            return true;
        }
        let v = &self.text[..];
        !self.wild
            && if host {
                s.strip_suffix(v).is_some_and(|under| under.ends_with(b"."))
            } else {
                s.strip_prefix(v).is_some_and(|rest| v.ends_with(b"/") || rest.starts_with(b"/"))
            }
    }
}

/// The first folder of a path; None where the path has no slash in front.
fn first(path: &[u8]) -> Option<&[u8]> {
    path.strip_prefix(b"/")?.split(|c| *c == b'/').next()
}

/// `path` is what `target`, the request's target as it was sent, says letter by letter: nothing in it was made
/// shorter or put together on the way, and no slash in it was written as anything else. Nor is there anything left to
/// make shorter (`path` is the caller's word: a site would do it).
pub fn plain(target: &[u8], path: &[u8]) -> bool {
    let raw = target.split(|c| *c == b'?').next().unwrap_or_default();
    let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16)).map(|n| n as u8);
    let (mut i, mut said) = (0, path.iter());
    while let Some(&c) = raw.get(i) {
        let (c, n) = match (c, hex(raw.get(i + 1)), hex(raw.get(i + 2))) {
            (b'%', Some(a), Some(b)) => (a << 4 | b, 3),
            (b'%', ..) => return false,
            _ => (c, 1),
        };
        if said.next() != Some(&c) || (c == b'/' && n == 3) {
            return false;
        }
        i += n;
    }
    let mut parts = path.split(|c| *c == b'/').skip(1).peekable();
    while let Some(p) = parts.next() {
        if p == b"." || p == b".." || (p.is_empty() && parts.peek().is_some()) {
            return false;
        }
    }
    said.next().is_none()
}

impl Entry {
    fn scope(&self, host: &[u8]) -> bool {
        !self.scoped
            || self.exact.contains(host)
            || host.strip_prefix(b"www.").is_some_and(|h| !h.is_empty() && self.exact.contains(h))
            || self.wild.iter().any(|p| p.is(host))
    }

    fn takes(&self, host: &[u8], path: &[u8], now: i64, who: &mut dyn Client) -> bool {
        self.value.takes(self.host, if self.host { host } else { path })
            && self.scope(host)
            && (self.until == 0 || now < self.until)
            && (self.countries.is_empty() || who.country().is_some_and(|c| self.countries.contains(&c)))
            && (self.networks.is_empty() || who.network().is_some_and(|n| self.networks.contains(&n)))
    }
}

fn number(s: &[u8]) -> Option<u64> {
    let digits = !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    digits.then(|| core::str::from_utf8(s).ok()?.parse().ok())?
}

/// `%XX` read; None for a byte that should have been one, or a half one.
fn text(s: &[u8]) -> Option<Vec<u8>> {
    let hex = |c: &u8| (*c as char).to_digit(16).map(|d| d as u8);
    let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
    while let Some(&c) = s.get(i) {
        match c {
            b'%' => {
                out.push(hex(s.get(i + 1)?)? << 4 | hex(s.get(i + 2)?)?);
                i += 3;
            }
            _ if c.is_ascii_alphanumeric() || b"._~/-*?".contains(&c) => {
                out.push(c);
                i += 1;
            }
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// An entry's first line without its `e `, and how many lines of each kind follow. None: not one this build reads.
fn entry(line: &[u8]) -> Option<(Entry, [u64; 4])> {
    let f: Vec<&[u8]> = line.split(|c| *c == b' ').collect();
    let [kind, what, until, r, s, c, n, value] = f[..] else { return None };
    let host = match kind {
        b"host" => true,
        b"path" => false,
        _ => return None,
    };
    let what = match what {
        b"all" => What::All,
        b"critical" => What::Critical,
        b"rules" => What::Rules(Mode::Disabled, Vec::new()),
        b"disabled" => return None,
        m => What::Rules(Mode::of(core::str::from_utf8(m).ok()?)?, Vec::new()),
    };
    let value = text(value)?;
    if !host && value[0] != b'/' {
        return None;
    }
    let e = Entry {
        host,
        what,
        until: i64::try_from(number(until)?).ok()?,
        value: Pattern::new(&value),
        scoped: false,
        exact: HashSet::new(),
        wild: Vec::new(),
        countries: Vec::new(),
        networks: Vec::new(),
    };
    Some((e, [number(r)?, number(s)?, number(c)?, number(n)?]))
}

impl Entry {
    /// One more line of it; false: it cannot be read.
    fn line(&mut self, kind: u8, v: &[u8]) -> bool {
        match kind {
            b'r' => match (&mut self.what, number(v).and_then(|n| u32::try_from(n).ok())) {
                (What::Rules(_, l), Some(n)) if n > 0 && n <= 0xffff => l.push(n),
                _ => return false,
            },
            b's' => {
                self.scoped = true;
                // one that cannot be read takes no host; the others of the scope stay
                match text(v).map(|h| Pattern::new(&h)) {
                    Some(p) if p.wild => self.wild.push(p),
                    Some(p) => {
                        self.exact.insert(p.text);
                    }
                    None => {}
                }
            }
            b'c' => match v {
                [a @ b'A'..=b'Z', b @ b'A'..=b'Z'] => self.countries.push([*a, *b]),
                _ => return false,
            },
            b'n' => match number(v).and_then(|n| u32::try_from(n).ok()) {
                Some(n) if n > 0 => self.networks.push(n),
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    /// What it is for is said, and only named rules for some clients.
    fn whole(&self) -> bool {
        match &self.what {
            What::Rules(m, l) if *m != Mode::Logonly || !l.is_empty() => !l.is_empty(),
            _ => self.countries.is_empty() && self.networks.is_empty(),
        }
    }
}

/// A file's content number, when it was written, and what follows its first line; checked against its sum.
fn parts(b: &[u8]) -> Result<(u64, i64, &[u8]), String> {
    let nl = b.iter().take(256).position(|&c| c == b'\n').ok_or("not a file of excludes")?;
    let head: Vec<&[u8]> = b[..nl].split(|c| *c == b' ').collect();
    let [b"CFMEXCL1", seq, written, sum] = head[..] else { return Err("not a file of excludes".into()) };
    let rest = &b[nl + 1..];
    let of = sha256::digest(&[seq, b" ", written, b"\n", rest].concat());
    if sha256::hex(&of).as_bytes() != sum {
        return Err("damaged: the checksum does not match".into());
    }
    let written = number(written).and_then(|n| i64::try_from(n).ok()).ok_or("no time")?;
    Ok((number(seq).ok_or("no content number")?, written, rest))
}

impl Excludes {
    /// Is `b` this same list, written again? The daemon does so every minute, and a long one takes a while to read.
    /// Then its time is taken over.
    pub fn renew(&mut self, b: &[u8]) -> bool {
        match parts(b) {
            Ok((seq, written, rest)) if seq == self.seq && rest == self.body => {
                self.written = written;
                true
            }
            _ => false,
        }
    }

    /// Checks a whole file.
    pub fn open(b: &[u8]) -> Result<Excludes, String> {
        let (seq, written, rest) = parts(b)?;
        let mut x = Excludes { seq, written, body: rest.to_vec(), ..Default::default() };
        let mut lines = rest.strip_suffix(b"\n").ok_or("cut short")?.split(|c| *c == b'\n').enumerate().peekable();
        let mut said = 0u64;
        loop {
            let Some((n, line)) = lines.next() else { return Err("cut short: no end".into()) };
            let bad = |why: &str| format!("line {}: {why}", n + 2);
            if let Some(count) = line.strip_prefix(b"end ") {
                if lines.peek().is_some() || number(count) != Some(said) {
                    return Err(bad("the end is not where it should be"));
                }
                return Ok(x);
            }
            let mut e = entry(line.strip_prefix(b"e ").ok_or_else(|| bad("not an entry's"))?);
            let mut seen = [0u64; 4];
            said += 1;
            while let Some((n, line)) = lines.next_if(|(_, l)| !l.starts_with(b"e ") && !l.starts_with(b"end ")) {
                let [kind @ b'a'..=b'z', b' ', v @ ..] = line else { return Err(format!("line {}: not one of an entry's", n + 2)) };
                if let Some(i) = b"rscn".iter().position(|k| k == kind) {
                    seen[i] += 1;
                }
                if !e.as_mut().is_some_and(|(e, _)| e.line(*kind, v)) {
                    e = None;
                }
            }
            match e {
                Some((e, lines)) if lines == seen && e.whole() => x.put(e),
                _ => x.left += 1,
            }
        }
    }

    fn put(&mut self, e: Entry) {
        let at = self.entries.len() as u32;
        let v = &e.value.text;
        let folder = first(v).filter(|f| !f.iter().any(|c| b"*?".contains(c)) && &v[..] != b"/");
        match (e.host, folder) {
            (true, _) if !e.value.wild => self.hosts.entry(v.clone()).or_default().push(at),
            _ if e.scoped && e.wild.is_empty() => {
                for h in &e.exact {
                    self.sites.entry(h.clone()).or_default().push(at);
                }
            }
            (false, Some(f)) => self.paths.entry(f.to_vec()).or_default().push(at),
            _ => self.rest.push(at),
        }
        self.entries.push(e);
    }

    /// What is excluded for a request to `host` and `path` (`$host`, `$uri`) at `now`. `plain`: the path is as it was
    /// sent ([`plain`]), for the site gets it as sent; else no entry on a path counts.
    ///
    /// Where two say another thing of a rule, the one on a path counts, and of two on a path (or two on a host) the one
    /// that does less. One for all rules says nothing of a rule that is named, unless it alone is on a path.
    pub fn ask(&self, host: &[u8], path: &[u8], plain: bool, now: i64, who: &mut dyn Client) -> Said {
        let nothing = Said::Runs { critical: false, rules: Vec::new() };
        if self.entries.is_empty() || host.is_empty() || path.is_empty() {
            return nothing;
        }
        let (host, path) = (lower(host), lower(path));
        // the name itself, then what follows each of its dots
        let names = core::iter::once(0).chain(host.iter().enumerate().filter(|(_, c)| **c == b'.').map(|(i, _)| i + 1));
        let by_host = names.filter_map(|i| self.hosts.get(&host[i..]));
        // (a site takes its www. too)
        let site = host.strip_prefix(b"www.").and_then(|h| self.sites.get(h));
        let by_site = self.sites.get(&host[..]).into_iter().chain(site);
        let by_path = first(&path).and_then(|f| self.paths.get(f));
        // by rule: is it a path's, and what the rule does
        let (mut critical, mut rules) = (false, HashMap::<u32, (bool, Mode)>::new());
        for &at in by_host.chain(by_site).chain(by_path).chain([&self.rest]).flatten() {
            let e = &self.entries[at as usize];
            if !(e.host || plain) || !e.takes(&host, &path, now, who) {
                continue;
            }
            match &e.what {
                What::All => return Said::All,
                What::Critical => critical = true,
                What::Rules(m, l) => {
                    for id in if l.is_empty() { &[0][..] } else { l } {
                        let had = rules.entry(*id).or_insert((!e.host, *m));
                        *had = match (!e.host, had.0) {
                            (true, false) => (true, *m),
                            (false, true) => *had,
                            (on_path, _) => (on_path, had.1.min(*m)),
                        };
                    }
                }
            }
        }
        if rules.get(&0).is_some_and(|all| all.0) {
            rules.retain(|id, r| *id == 0 || r.0);
        }
        let mut rules: Vec<(u32, Mode)> = rules.into_iter().map(|(id, r)| (id, r.1)).collect();
        rules.sort_unstable();
        Said::Runs { critical, rules }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// When the daemon wrote the file, Unix seconds.
    pub fn written(&self) -> i64 {
        self.written
    }

    /// Entries for the whole WAF, for all but the kept families, for rules that do not count, for those that do another
    /// thing, and those left out.
    pub fn counts(&self) -> [usize; 5] {
        let n = |f: fn(&What) -> bool| self.entries.iter().filter(|e| f(&e.what)).count();
        [
            n(|w| *w == What::All),
            n(|w| *w == What::Critical),
            n(|w| matches!(w, What::Rules(Mode::Disabled, _))),
            n(|w| matches!(w, What::Rules(m, _) if *m != Mode::Disabled)),
            self.left,
        ]
    }
}
