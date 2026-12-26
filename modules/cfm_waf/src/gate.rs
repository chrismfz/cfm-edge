//! Which rules on a request can say anything of it, before any is asked.
//!
//! Nearly every request is none of their business, and between two requests a worker's
//! caches fill with everything else: then only to reach a rule, its conditions and its
//! strings costs a microsecond, and with every rule that comes it costs more. So what a
//! rule cannot do without (a header that is there, a method, one of its strings in the
//! value it reads) stands here, for all of them, in one small table that is read from its
//! start to its end, and a rule is asked only when a request has it.
//!
//! It only ever says that a rule **cannot** match. A value is looked through for three
//! bytes of each string, which other text may hold too; then the rule runs as if this did
//! not exist. It changes what an answer costs, never the answer (`tests/gate.rs`,
//! `fuzz_targets/ask.rs`). Like the look at a body ([`crate::present`]) it is not paid for
//! out of the budget: a value is walked once for each kind of look (three at most), however
//! many rules read it, and a request that would run out of its budget gets no fewer rules
//! answered.

use std::cell::Cell;
use std::collections::HashSet;

use crate::heads::shell_near;
use crate::request::Asked;

/// Where a value of the request's stands.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Src {
    Uri,
    RawUri,
    Query,
    Host,
    Cookie,
    Method,
    /// every line of that name
    Header(Vec<u8>),
}

/// Something a rule, or a leg of one, cannot match without.
#[derive(Clone, Debug)]
pub(crate) enum Need {
    /// one of these in the value, whatever the case of its letters
    Words(Src, Vec<Vec<u8>>),
    /// so many bytes of it
    Long(Src, usize),
    /// a value that may be an address
    Address(Src),
    /// a line of this header, an empty one too
    Header(Vec<u8>),
    /// none
    NoHeader(Vec<u8>),
    /// two of them
    Twice(Vec<u8>),
    /// one of these methods
    Method(Vec<Vec<u8>>),
    /// this header absent or blank, or one of these strings in it
    BlankOr(Vec<u8>, Vec<Vec<u8>>),
    /// a Transfer-Encoding, or a Content-Length that is there twice or is no number
    Lengths,
    /// `() {`, or `()` encoded, in the value of some header
    Braces,
    /// so many bytes of headers
    Bytes(usize),
}

/// What a rule needs, and each of its legs.
pub(crate) struct Needs {
    pub all: Vec<Need>,
    pub legs: Vec<Vec<Need>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// The needs of leg `at` follow.
    Leg,
    Words,
    BlankOr,
    Long,
    Address,
    Header,
    NoHeader,
    Twice,
    Method,
    Lengths,
    Braces,
    Bytes,
}

#[derive(Clone, Copy)]
struct Step {
    kind: Kind,
    /// a source or a header, by its number
    at: u8,
    /// strings, a header or methods, a bit each; or a count
    data: u64,
}

const FIXED: usize = 6;
const NAMES: usize = 64;
/// The strings' groups, a bit each.
const GROUPS: usize = 64;
/// What stands behind a value's last byte.
const END: usize = 256;

pub(crate) struct Gates {
    steps: Vec<Step>,
    /// where each rule's begin, and the end of the last
    from: Vec<u32>,
    names: Names,
    methods: Vec<Vec<u8>>,
    words: Box<Words>,
}

/// The headers the rules name.
#[derive(Default)]
struct Names {
    all: Vec<Vec<u8>>,
    /// by [`Names::slot`], one more than its number
    slots: Vec<u8>,
    /// of these it is asked whether a line is blank, of these whether it is a number
    blank: u64,
    number: u64,
}

impl Names {
    const SLOTS: usize = 256;

    fn slot(name: &[u8]) -> usize {
        let of = |c: Option<&u8>| c.map_or(0, |c| usize::from(c | 0x20));
        (name.len() * 37 + of(name.first()) * 5 + of(name.last())) % Self::SLOTS
    }

    /// The number of `name`, a new one if there is room.
    fn add(&mut self, name: &[u8]) -> Option<usize> {
        if let Some(i) = self.all.iter().position(|n| n.eq_ignore_ascii_case(name)) {
            return Some(i);
        }
        if self.all.len() == NAMES {
            return None;
        }
        self.slots.resize(Self::SLOTS, 0);
        let mut s = Self::slot(name);
        while self.slots[s] != 0 {
            s = (s + 1) % Self::SLOTS;
        }
        self.all.push(name.to_ascii_lowercase());
        self.slots[s] = self.all.len() as u8;
        Some(self.all.len() - 1)
    }

    fn find(&self, name: &[u8]) -> Option<usize> {
        let mut s = Self::slot(name);
        loop {
            let i = usize::from(*self.slots.get(s)?).checked_sub(1)?;
            if self.all[i].eq_ignore_ascii_case(name) {
                return Some(i);
            }
            s = (s + 1) % Self::SLOTS;
        }
    }
}

/// Which groups may have a string in a value: of each string three bytes in a row (or all
/// it has) are looked for, `[n]` which groups have that byte as their n-th.
#[repr(align(64))]
struct Words([[u64; 4]; END + 1]);

impl Words {
    fn look(&self, v: &[u8], seen: &mut (u64, u64, u64)) {
        let (mut one, mut two, mut hit) = *seen;
        for &c in v {
            let of = &self.0[usize::from(c)];
            hit |= two & of[2];
            two = one & of[1];
            one = of[0];
        }
        *seen = (one, two, hit);
    }

    fn within(&self, v: &[u8]) -> u64 {
        let mut seen = (0, 0, 0);
        self.look(v, &mut seen);
        let (one, two, hit) = seen;
        let end = &self.0[END];
        hit | two & end[2] | one & end[1] & end[2]
    }

    /// `at`: the string's bytes to look for, three at most.
    fn put(&mut self, group: usize, at: &[u8]) {
        for n in 0..3 {
            match at.get(n) {
                Some(&c) => {
                    self.0[usize::from(c.to_ascii_lowercase())][n] |= 1 << group;
                    self.0[usize::from(c.to_ascii_uppercase())][n] |= 1 << group;
                }
                None => self.0.iter_mut().for_each(|of| of[n] |= 1 << group),
            }
        }
    }
}

/// What requests are made of: three bytes that stand in it tell a string badly.
const USUAL: &str = "/ /index.php /wp-content/themes/shop/assets/css/style.min.css?ver=6.4.2 /wp-login.php \
    /wp-admin/admin-ajax.php /el/product-category/shoes/page/2/ /images/logo-300x200.jpg.webp /cart/checkout/ \
    /wp-json/wc/store/v1/ /api/v2/users /favicon.ico /robots.txt /sitemap_index.xml /js/jquery.min.js \
    Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 \
    Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) Version/18.6 Mobile/15E148 Mozilla/5.0 (Linux; Android 10; K) \
    Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:145.0) Gecko/20100101 Firefox/145.0 Edg/143.0 \
    (compatible; Googlebot/2.1; +http://www.google.com/bot.html) bingbot facebookexternalhit/1.1 WordPress/6.8 \
    text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8 gzip, deflate, br \
    application/x-www-form-urlencoded; charset=UTF-8 application/json multipart/form-data; boundary=----WebKitFormBoundary \
    https://www.example.gr/ GET POST HEAD";

/// What of a string to look for: the three bytes of it that a usual request holds least.
struct Usual {
    threes: HashSet<Vec<u8>>,
    /// how often each byte stands in it
    bytes: [usize; 256],
}

impl Usual {
    fn new() -> Usual {
        let all = USUAL.to_ascii_lowercase().into_bytes();
        let mut bytes = [0; 256];
        all.iter().for_each(|c| bytes[usize::from(*c)] += 1);
        Usual {
            threes: all.windows(3).map(<[u8]>::to_vec).collect(),
            bytes,
        }
    }

    fn telling<'a>(&self, s: &'a [u8]) -> &'a [u8] {
        let often = |w: &[u8]| {
            let w = w.to_ascii_lowercase();
            let each = w.iter().map(|c| self.bytes[usize::from(*c)]).sum::<usize>();
            (self.threes.contains(&w), each)
        };
        s.windows(3).min_by_key(|w| often(w)).unwrap_or(s)
    }
}

impl Gates {
    pub(crate) fn new(rules: &[Needs]) -> Gates {
        let mut g = Gates {
            steps: Vec::new(),
            from: vec![0],
            names: Names::default(),
            methods: Vec::new(),
            words: Box::new(Words([[0; 4]; END + 1])),
        };
        let lists = Lists::new(rules);
        for (group, at) in lists.put.iter().enumerate() {
            at.iter().for_each(|s| g.words.put(group, s));
        }
        for r in rules {
            r.all.iter().for_each(|n| g.step(n, &lists));
            for (i, l) in r.legs.iter().enumerate() {
                g.steps.push(Step {
                    kind: Kind::Leg,
                    at: i as u8,
                    data: 0,
                });
                l.iter().for_each(|n| g.step(n, &lists));
            }
            g.from.push(g.steps.len() as u32);
        }
        g.steps.shrink_to_fit();
        g
    }

    /// A need there is no room for is left out: the rule is asked more often.
    fn step(&mut self, n: &Need, lists: &Lists) {
        let mut bit = |n: &[u8]| Some(1 << self.names.add(n)?);
        let mut push = |kind, at: usize, data| {
            self.steps.push(Step {
                kind,
                at: at as u8,
                data,
            })
        };
        match n {
            Need::Words(src, l) => {
                if let (Some(at), Some(groups)) = (self.names.src(src), lists.of(l)) {
                    push(Kind::Words, at, groups);
                }
            }
            Need::BlankOr(name, l) => {
                if let (Some(b), Some(at), Some(groups)) = (bit(name), self.names.add(name), lists.of(l)) {
                    self.names.blank |= b;
                    push(Kind::BlankOr, at + FIXED, groups);
                }
            }
            Need::Long(src, n) => {
                if let Some(at) = self.names.src(src) {
                    push(Kind::Long, at, *n as u64);
                }
            }
            Need::Address(src) => {
                if let Some(at) = self.names.src(src) {
                    push(Kind::Address, at, 0);
                }
            }
            Need::Header(name) => bit(name).into_iter().for_each(|b| push(Kind::Header, 0, b)),
            Need::NoHeader(name) => bit(name).into_iter().for_each(|b| push(Kind::NoHeader, 0, b)),
            Need::Twice(name) => bit(name).into_iter().for_each(|b| push(Kind::Twice, 0, b)),
            Need::Lengths => {
                if let (Some(cl), Some(te)) = (bit(b"content-length"), bit(b"transfer-encoding")) {
                    self.names.number |= cl;
                    push(Kind::Lengths, cl.trailing_zeros() as usize, te);
                }
            }
            Need::Method(l) => {
                let mut bits = 0;
                for m in l {
                    let at = self.methods.iter().position(|x| x == m);
                    if at.is_none() && self.methods.len() == 64 {
                        return;
                    }
                    bits |= 1 << at.unwrap_or_else(|| {
                        self.methods.push(m.clone());
                        self.methods.len() - 1
                    });
                }
                push(Kind::Method, 0, bits);
            }
            Need::Braces => push(Kind::Braces, 0, 0),
            Need::Bytes(n) => push(Kind::Bytes, 0, *n as u64),
        }
    }

    /// What of a request every rule's needs are held against.
    pub(crate) fn look<'a>(&'a self, q: &'a Asked<'a>) -> Seen<'a> {
        let mut s = Seen {
            q,
            gates: self,
            there: 0,
            twice: 0,
            blank: 0,
            no_number: 0,
            bytes: 0,
            method: 0,
            first: [0; NAMES],
            words: [const { Cell::new(None) }; FIXED + NAMES],
            braces: Cell::new(None),
            shape: [const { Cell::new(None) }; FIXED + NAMES],
        };
        for (n, (k, v)) in q.headers.iter().enumerate() {
            s.bytes += k.len() + v.len() + 4;
            let Some(i) = self.names.find(k) else {
                continue;
            };
            let bit = 1 << i;
            if s.there & bit == 0 {
                s.first[i] = n as u32;
            }
            s.twice |= s.there & bit;
            s.there |= bit;
            if self.names.blank & bit != 0 && v.iter().all(space) {
                s.blank |= bit;
            }
            if self.names.number & bit != 0 && !v.iter().all(u8::is_ascii_digit) {
                s.no_number |= bit;
            }
        }
        let same = self.methods.iter().position(|m| m == q.method);
        s.method = same.map_or(0, |i| 1 << i);
        s
    }

    /// Which legs of rule `i` may match, a bit each; 0: it cannot.
    pub(crate) fn legs(&self, i: usize, s: &Seen) -> u16 {
        let (mut on, mut leg, mut holds) = (0, None, true);
        for step in &self.steps[self.from[i] as usize..self.from[i + 1] as usize] {
            if step.kind == Kind::Leg {
                match leg {
                    None if !holds => return 0,
                    Some(n) if holds => on |= 1u16 << n,
                    _ => {}
                }
                (leg, holds) = (Some(step.at), true);
            } else {
                holds = holds && s.holds(step);
            }
        }
        match leg {
            Some(n) if holds => on | 1u16 << n,
            _ => on,
        }
    }
}

impl Names {
    /// A source by its number: the fixed ones, then the headers.
    fn src(&mut self, s: &Src) -> Option<usize> {
        Some(match s {
            Src::Uri => 0,
            Src::RawUri => 1,
            Src::Query => 2,
            Src::Host => 3,
            Src::Cookie => 4,
            Src::Method => 5,
            Src::Header(n) => FIXED + self.add(n)?,
        })
    }
}

/// Lua's `%s`.
fn space(c: &u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

/// The rules' lists of strings, each with its groups.
struct Lists<'a> {
    all: Vec<(&'a Vec<Vec<u8>>, u64)>,
    /// what each group looks for
    put: Vec<Vec<&'a [u8]>>,
}

impl<'a> Lists<'a> {
    fn new(rules: &'a [Needs]) -> Lists<'a> {
        let needs = rules.iter().flat_map(|r| r.all.iter().chain(r.legs.iter().flatten()));
        let mut all: Vec<(&Vec<Vec<u8>>, u64)> = Vec::new();
        for n in needs {
            if let Need::Words(_, l) | Need::BlankOr(_, l) = n {
                if !all.iter().any(|a| a.0 == l) && all.len() < GROUPS {
                    all.push((l, 0));
                }
            }
        }
        // the more strings share a group, the more other text looks like one of them
        let mut parts = vec![1; all.len()];
        let crowd = |i: usize, n: usize| all[i].0.len() / n;
        for _ in all.len()..GROUPS {
            let most = (0..all.len()).max_by_key(|&i| crowd(i, parts[i]));
            match most.filter(|&i| crowd(i, parts[i]) > 1) {
                Some(i) => parts[i] += 1,
                None => break,
            }
        }
        let mut put: Vec<Vec<&[u8]>> = Vec::new();
        let usual = Usual::new();
        for ((l, groups), n) in all.iter_mut().zip(parts) {
            let mut at: Vec<&[u8]> = l.iter().map(|s| usual.telling(s)).collect();
            at.sort();
            at.dedup();
            for part in at.chunks(at.len().div_ceil(n).max(1)) {
                *groups |= 1 << put.len();
                put.push(part.to_vec());
            }
        }
        Lists { all, put }
    }

    fn of(&self, l: &Vec<Vec<u8>>) -> Option<u64> {
        self.all.iter().find(|a| a.0 == l).map(|a| a.1)
    }
}

pub(crate) struct Seen<'a> {
    q: &'a Asked<'a>,
    gates: &'a Gates,
    there: u64,
    twice: u64,
    /// some line of it is blank
    blank: u64,
    /// some line of it is no number
    no_number: u64,
    /// all headers, as nginx got them but for the line ends
    bytes: usize,
    method: u64,
    /// the first line of each header the rules name
    first: [u32; NAMES],
    words: [Cell<Option<u64>>; FIXED + NAMES],
    braces: Cell<Option<bool>>,
    /// how long the longest value is, and whether one may be an address
    shape: [Cell<Option<(u32, bool)>>; FIXED + NAMES],
}

impl Seen<'_> {
    fn holds(&self, s: &Step) -> bool {
        match s.kind {
            Kind::Leg => true,
            Kind::Words => self.within(usize::from(s.at)) & s.data != 0,
            Kind::BlankOr => {
                let bit = 1 << (usize::from(s.at) - FIXED);
                self.there & bit == 0 || self.blank & bit != 0 || self.within(usize::from(s.at)) & s.data != 0
            }
            Kind::Long => u64::from(self.shape(usize::from(s.at)).0) >= s.data,
            Kind::Address => self.shape(usize::from(s.at)).1,
            Kind::Header => self.there & s.data != 0,
            Kind::NoHeader => self.there & s.data == 0,
            Kind::Twice => self.twice & s.data != 0,
            Kind::Method => self.method & s.data != 0,
            Kind::Lengths => self.there & s.data != 0 || (self.twice | self.no_number) & 1 << s.at != 0,
            Kind::Braces => self.braces(),
            Kind::Bytes => self.bytes as u64 >= s.data,
        }
    }

    fn braces(&self) -> bool {
        if let Some(b) = self.braces.get() {
            return b;
        }
        let b = self.q.headers.iter().any(|(_, v)| shell_near(v));
        self.braces.set(Some(b));
        b
    }

    /// Whether `of` holds on a value of the source's.
    fn any(&self, src: usize, of: impl Fn(&[u8]) -> bool) -> bool {
        let q = self.q;
        let one = match src {
            0 => q.uri,
            1 => q.raw_uri,
            2 => q.query,
            3 => q.host,
            4 => q.cookie,
            5 => Some(q.method),
            _ => {
                let i = src - FIXED;
                if self.there >> i & 1 == 0 {
                    return false;
                }
                let first = self.first[i] as usize;
                if self.twice >> i & 1 != 0 {
                    let name = &self.gates.names.all[i];
                    let named = q.headers[first..].iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
                    return named.into_iter().any(|(_, v)| of(v));
                }
                Some(q.headers[first].1)
            }
        };
        one.is_some_and(of)
    }

    fn shape(&self, src: usize) -> (u32, bool) {
        if let Some(s) = self.shape[src].get() {
            return s;
        }
        let all = Cell::new((0, false));
        self.any(src, |v| {
            let (long, address) = all.get();
            let first = v.iter().find(|c| !space(c));
            let one = first.is_some_and(u8::is_ascii_digit) || v.contains(&b':') || v.contains(&b'[');
            all.set((long.max(u32::try_from(v.len()).unwrap_or(u32::MAX)), address || one));
            false
        });
        self.shape[src].set(Some(all.get()));
        all.get()
    }

    /// The groups that may have a string in it.
    fn within(&self, src: usize) -> u64 {
        if let Some(w) = self.words[src].get() {
            return w;
        }
        let all = Cell::new(0);
        self.any(src, |v| {
            all.set(all.get() | self.gates.words.within(v));
            false
        });
        self.words[src].set(Some(all.get()));
        all.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<Vec<u8>> {
        v.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    fn one(all: Vec<Need>) -> Gates {
        Gates::new(&[Needs {
            all,
            legs: vec![vec![]],
        }])
    }

    fn ask(g: &Gates, uri: &str, headers: &[(&str, &str)]) -> bool {
        let headers: Vec<_> = headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
        let q = Asked {
            method: b"GET",
            uri: Some(uri.as_bytes()),
            headers: &headers,
            ..Asked::default()
        };
        g.legs(0, &g.look(&q)) != 0
    }

    #[test]
    fn strings_of_every_length() {
        for (s, yes, no) in [
            ("'", &["'", "a'", "'a", "a'b", "''"][..], &["", "a", "\""][..]),
            ("<?", &["<?", "a<?", "<?a", "<<?"], &["<", "?", "?<", "< ?"]),
            (".SH", &[".sh", "/a.sh", "a.Shx", "..sh"], &[".s", "sh", ". sh"]),
            ("/.git/", &["/a/.git/b", "/.GIT/"], &["/a/b/", "/index.php"]),
        ] {
            let g = one(vec![Need::Words(Src::Uri, l(&[s]))]);
            assert!(yes.iter().all(|v| ask(&g, v, &[])), "{s}");
            assert!(!no.iter().any(|v| ask(&g, v, &[])), "{s}");
        }
    }

    #[test]
    fn headers() {
        let name = || b"x-a".to_vec();
        let any = |n: Need, of: &[&[(&str, &str)]]| {
            let g = one(vec![n]);
            of.iter().map(|h| u8::from(ask(&g, "/", h))).collect::<Vec<_>>()
        };
        let of: [&[(&str, &str)]; 6] = [
            &[],
            &[("X-A", "")],
            &[("x-a", " "), ("b", "1")],
            &[("x-a", "1")],
            &[("b", "tool"), ("X-a", "1"), ("x-A", "a TOOL")],
            &[("X-A", "1"), ("x-a", "")],
        ];
        assert_eq!(any(Need::Header(name()), &of), [0, 1, 1, 1, 1, 1]);
        assert_eq!(any(Need::NoHeader(name()), &of), [1, 0, 0, 0, 0, 0]);
        assert_eq!(any(Need::Twice(name()), &of), [0, 0, 0, 0, 1, 1]);
        assert_eq!(any(Need::Words(Src::Header(name()), l(&["tool"])), &of), [0, 0, 0, 0, 1, 0]);
        assert_eq!(any(Need::BlankOr(name(), l(&["tool"])), &of), [1, 1, 1, 0, 1, 1]);
        assert_eq!(any(Need::Bytes(8), &of), [0, 0, 1, 1, 1, 1]);
        // every line counts, whichever the rule reads
        let two: [&[(&str, &str)]; 2] = [&[("X-A", "1.2.3.4"), ("x-a", "b")], &[("x-a", "b"), ("x-a", "::1")]];
        assert_eq!(any(Need::Address(Src::Header(name())), &two), [1, 1]);
        assert_eq!(any(Need::Long(Src::Header(name()), 3), &two), [1, 1]);
        assert_eq!(any(Need::Long(Src::Header(name()), 8), &two), [0, 0]);
    }

    #[test]
    fn values() {
        let long = one(vec![Need::Long(Src::Uri, 4)]);
        assert_eq!(["", "abc", "abcd", "abcde"].map(|v| ask(&long, v, &[])), [false, false, true, true]);
        let host = one(vec![Need::Address(Src::Uri)]);
        for v in ["1.2.3.4", " \x0b1.2.3.4:80", "[1.2.3.4]", "[::1]:80", "fe80::1", "::"] {
            assert!(ask(&host, v, &[]), "{v}");
        }
        assert!(!["", "a.gr", "www.1a.gr"].iter().any(|v| ask(&host, v, &[])));
        // blank is Lua's `%s`
        let ua = one(vec![Need::BlankOr(b"ua".to_vec(), l(&["curl"]))]);
        assert_eq!([" \t\x0b\x0c\r\n", "\x0b", "\u{a0}", "x"].map(|v| ask(&ua, "/", &[("UA", v)])), [true, true, false, false]);
        let len = one(vec![Need::Lengths]);
        let name = "Content-Length";
        assert!(!ask(&len, "/", &[(name, "12")]) && !ask(&len, "/", &[]));
        for h in [&[(name, "1,2")][..], &[(name, "1"), (name, "1")], &[(name, "1"), ("transfer-encoding", "")]] {
            assert!(ask(&len, "/", h), "{h:?}");
        }
        let shell = one(vec![Need::Braces]);
        assert_eq!(["() {", "a%28%29%20{", "(){", "%28"].map(|v| ask(&shell, "/", &[("x", v)])), [true, true, false, false]);
    }

    /// More headers, lists and methods than there is room for: the rules run.
    #[test]
    fn no_room() {
        let rule = |i: usize| Needs {
            all: vec![
                Need::Header(format!("x-{i}").into_bytes()),
                Need::Method(l(&[&format!("M{i}")])),
                Need::Words(Src::Uri, l(&[&format!("w{i}w")])),
            ],
            legs: vec![vec![]],
        };
        let g = Gates::new(&(0..100).map(rule).collect::<Vec<_>>());
        let q = Asked {
            uri: Some(b"/"),
            ..Asked::default()
        };
        let on: Vec<u16> = (0..100).map(|i| g.legs(i, &g.look(&q))).collect();
        assert!(on[..64].iter().all(|n| *n == 0) && on[64..].iter().all(|n| *n == 1), "{on:?}");
    }
}
