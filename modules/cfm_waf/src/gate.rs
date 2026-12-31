//! Which rules on a request can say anything of it, before any is asked.
//!
//! Nearly every request is none of their business, and between two requests a worker's
//! caches fill with everything else: then only to reach a rule, its conditions and its
//! strings costs a microsecond, and with every rule that comes it costs more. So what a
//! rule cannot do without (a header that is there, a method, one of its strings in the
//! value it reads) stands here, for all of them, in one small table that is read from its
//! start to its end, and a rule is asked only when a request has it.
//!
//! It only ever says that a rule **cannot** match. A value is looked through for four
//! bytes of each string, which other text may hold too; then the rule runs as if this did
//! not exist. It changes what an answer costs, never the answer (`tests/gate.rs`,
//! `fuzz_targets/ask.rs`). Like the look at a body ([`crate::present`]) it is not paid for
//! out of the budget: a value is walked once for each kind of look (three at most), however
//! many rules read it, and a request that would run out of its budget gets no fewer rules
//! answered.

use std::cell::Cell;
use std::collections::HashSet;

use crate::body::control;
use crate::client::no_client;
use crate::fields::{content_type, media};
use crate::heads::near;
use crate::request::Asked;
use crate::texts::{Look, Text, Texts, TEXTS};

/// Where a value of the request's stands.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Src {
    Uri,
    RawUri,
    Query,
    Host,
    Cookie,
    Method,
    /// the body as it was sent; only for [`Need::Long`]
    Body,
    /// what cfm_body says of it
    Facts,
    /// what is made of the path, the query and the body; only for [`Need::Words`]
    Text(Text),
    /// every line of that name
    Header(Vec<u8>),
}

impl Src {
    fn text(&self) -> bool {
        matches!(self, Src::Text(_))
    }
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
    /// `${`, encoded or not, in the value of some header
    Lookups,
    /// a control byte in the query as it was sent
    Control,
    /// a field of the query with so many bytes in its value (behind the first `=`), each
    /// `%` with two more taken for one: so not for what may hold a `%`
    Pair(usize),
    /// so many bytes of headers
    Bytes(usize),
    /// a query or a body that [`Text::All`] has not all of
    NotWhole,
    /// a POST with a multipart body
    Multipart,
    /// a client that is a proxy
    Proxy,
    /// a body, and no POST ([`Asked::not_posted`])
    NotPosted,
    /// all of one of these
    Any(Vec<Vec<Need>>),
}

impl Need {
    /// The strings it looks for, in the texts or in everything else.
    fn lists<'a>(&'a self, text: bool, put: &mut dyn FnMut(&'a Vec<Vec<u8>>)) {
        match self {
            Need::Words(src, l) if src.text() == text => put(l),
            Need::BlankOr(_, l) if !text => put(l),
            Need::Any(all) => all.iter().flatten().for_each(|n| n.lists(text, put)),
            _ => {}
        }
    }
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
    /// The next `data` steps are lists of needs with an `Or` between them, and one list is
    /// enough.
    Any,
    Or,
    NotWhole,
    Multipart,
    Proxy,
    NotPosted,
    /// `data` and `more`: the groups, in a text
    TextWords,
    /// the same in any other value, `data` alone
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
    Lookups,
    Control,
    Pair,
    Bytes,
}

#[derive(Clone, Copy)]
struct Step {
    kind: Kind,
    /// a source or a header, by its number
    at: u8,
    /// strings, a header or methods, a bit each; or a count
    data: u128,
    /// the texts' groups from the 129th on
    more: u128,
}

/// The sources that are no header: eight, and the texts from [`TEXT`] on.
const FIXED: usize = TEXT + TEXTS;
const TEXT: usize = 8;
const NAMES: usize = 64;
/// The strings' groups, a bit each: of the request's own values, and of the texts, which
/// most rules' lists are for. Where the lists come near to the groups they are not split
/// any more, and rules run that have nothing in the request (`tests/heads.rs`,
/// `what_runs_on_a_visitors_request`).
const GROUPS: usize = 128;
const TEXT_GROUPS: usize = 2 * GROUPS;
/// A bit for each group; the request's own values have the first half.
type Groups = [u128; TEXT_GROUPS / GROUPS];
/// What stands behind a value's last byte.
const END: usize = 256;

pub(crate) struct Gates {
    steps: Vec<Step>,
    /// where each rule's begin, and the end of the last
    from: Vec<u32>,
    names: Names,
    methods: Vec<Vec<u8>>,
    /// of the request's own values, and of the texts made of them: a value is walked
    /// with one of the two, and each has all its groups for its own strings
    own: Box<Words<1>>,
    text: Box<Words<2>>,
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

/// Which groups may have a string in a value: of each string four bytes in a row (or all
/// it has) are looked for, `[n]` which groups have that byte as their n-th.
#[repr(align(64))]
struct Words<const N: usize>([[[u128; N]; 4]; END + 1]);

/// The groups whose first one, two and three bytes were the last ones read, and those
/// that had all four.
type Held<const N: usize> = [[u128; N]; 4];

impl<const N: usize> Words<N> {
    fn new() -> Box<Self> {
        Box::new(Words([[[0; N]; 4]; END + 1]))
    }

    fn look(&self, v: &[u8], held: &mut Held<N>) {
        let [mut one, mut two, mut three, mut hit] = *held;
        for &c in v {
            let of = &self.0[usize::from(c)];
            for i in 0..N {
                hit[i] |= three[i] & of[3][i];
                three[i] = two[i] & of[2][i];
                two[i] = one[i] & of[1][i];
                one[i] = of[0][i];
            }
        }
        *held = [one, two, three, hit];
    }

    fn within(&self, v: &[u8]) -> [u128; N] {
        let mut held = [[0; N]; 4];
        self.look(v, &mut held);
        self.end(held)
    }

    /// Behind the last byte: the strings of less than four.
    fn end(&self, [one, two, three, hit]: Held<N>) -> [u128; N] {
        let [_, b, c, d] = &self.0[END];
        std::array::from_fn(|i| hit[i] | three[i] & d[i] | two[i] & c[i] & d[i] | one[i] & b[i] & c[i] & d[i])
    }

    /// `at`: the string's bytes to look for, four at most. A space is a `+` too: one
    /// text has it for the other.
    fn put(&mut self, group: usize, at: &[u8]) {
        let (i, bit) = (group / GROUPS, 1 << (group % GROUPS));
        for n in 0..4 {
            match at.get(n) {
                Some(&c) => {
                    self.0[usize::from(c.to_ascii_lowercase())][n][i] |= bit;
                    self.0[usize::from(c.to_ascii_uppercase())][n][i] |= bit;
                    if c == b' ' {
                        self.0[usize::from(b'+')][n][i] |= bit;
                    }
                }
                None => self.0.iter_mut().for_each(|of| of[n][i] |= bit),
            }
        }
    }
}

/// What requests are made of: four bytes that stand in it tell a string badly.
const USUAL: &str = "/|/index.php|/wp-content/themes/shop/assets/css/style.min.css?ver=6.4.2|/wp-login.php|\
    /wp-admin/admin-ajax.php|/el/product-category/shoes/page/2/|/images/logo-300x200.jpg.webp|/cart/checkout/|\
    /wp-json/wc/store/v1/|/api/v2/users|/favicon.ico|/robots.txt|/sitemap_index.xml|/js/jquery.min.js|/2026/12/new-year/|\
    Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0|\
    Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1|\
    Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36|\
    Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:145.0) Gecko/20100101 Firefox/145.0|WordPress/6.8; https://www.example.gr|\
    Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)|bingbot|facebookexternalhit/1.1|\
    text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8|gzip, deflate, br|\
    application/x-www-form-urlencoded; charset=UTF-8|application/json|multipart/form-data; boundary=----WebKitFormBoundary|\
    /shop/?orderby=price&min_price=10&max_price=200&filter_color=black&per_page=24|\
    /?utm_source=newsletter&utm_medium=email&utm_campaign=spring_2026&utm_content=button&fbclid=IwAR0|\
    /product/leather-boots/?attribute_pa_size=42&add-to-cart=1234&quantity=1|/?s=mens+shoes&post_type=product|\
    /index.php?option=com_content&view=article&id=12&Itemid=101&lang=el|/index.php?route=product/category&path=20_27|\
    ?redirect_to=https://www.example.gr/my-account/&reauth=1|?action=heartbeat&_nonce=1a2b3c4d5e&_=1766700000000|\
    ?items[]=1&items[]=2&date_from=2026-01-01&return=json&timestamp=1766700000&token=eyJhbGciOiJIUzI1NiJ9|\
    https://www.example.gr/|GET|POST|HEAD";

/// What of a string to look for: the four bytes of it that a usual request holds least.
struct Usual {
    fours: HashSet<Vec<u8>>,
    /// how often each byte stands in it
    bytes: [usize; 256],
}

impl Usual {
    fn new() -> Usual {
        let all = USUAL.to_ascii_lowercase().into_bytes();
        let mut bytes = [0; 256];
        all.iter().for_each(|c| bytes[usize::from(*c)] += 1);
        Usual {
            fours: all.windows(4).map(<[u8]>::to_vec).collect(),
            bytes,
        }
    }

    fn telling<'a>(&self, s: &'a [u8]) -> &'a [u8] {
        let often = |w: &[u8]| {
            let w = w.to_ascii_lowercase();
            let each = w.iter().map(|c| self.bytes[usize::from(*c)]).sum::<usize>();
            (self.fours.contains(&w), each)
        };
        s.windows(4).min_by_key(|w| often(w)).unwrap_or(s)
    }

    /// In how many of its values one of these, looked for as one group, seems to stand.
    fn mistaken(at: &[&[u8]]) -> usize {
        let mut words = Words::<1>::new();
        at.iter().for_each(|s| words.put(0, s));
        USUAL.split('|').filter(|v| words.within(v.as_bytes()) != [0]).count()
    }
}

impl Gates {
    pub(crate) fn new(rules: &[Needs]) -> Gates {
        let mut g = Gates {
            steps: Vec::new(),
            from: vec![0],
            names: Names::default(),
            methods: Vec::new(),
            own: Words::new(),
            text: Words::new(),
        };
        let lists = [false, true].map(|text| Lists::new(rules, text));
        for (group, at) in lists[0].put.iter().enumerate() {
            at.iter().for_each(|s| g.own.put(group, s));
        }
        for (group, at) in lists[1].put.iter().enumerate() {
            at.iter().for_each(|s| g.text.put(group, s));
        }
        for r in rules {
            r.all.iter().for_each(|n| g.step(n, &lists));
            for (i, l) in r.legs.iter().enumerate() {
                g.steps.push(Step {
                    kind: Kind::Leg,
                    at: i as u8,
                    data: 0,
                    more: 0,
                });
                l.iter().for_each(|n| g.step(n, &lists));
            }
            g.from.push(g.steps.len() as u32);
        }
        g.steps.shrink_to_fit();
        g
    }

    /// A need there is no room for is left out: the rule is asked more often.
    fn step(&mut self, n: &Need, lists: &[Lists; 2]) {
        if let Need::Any(all) = n {
            let first = self.steps.len();
            for (i, needs) in all.iter().enumerate() {
                let kind = if i == 0 { Kind::Any } else { Kind::Or };
                self.steps.push(Step { kind, at: 0, data: 0, more: 0 });
                let from = self.steps.len();
                needs.iter().for_each(|n| self.step(n, lists));
                if self.steps.len() == from {
                    // nothing is known of this one, so nothing of them all
                    self.steps.truncate(first);
                    return;
                }
            }
            let n = self.steps.len() - first;
            if let Some(s) = self.steps.get_mut(first) {
                s.data = n as u128 - 1;
            }
            return;
        }
        let mut bit = |n: &[u8]| Some(1u64 << self.names.add(n)?);
        let mut put = |kind, at: usize, [data, more]: Groups| {
            self.steps.push(Step {
                kind,
                at: at as u8,
                data,
                more,
            })
        };
        let mut push = |kind, at, data| put(kind, at, [data, 0]);
        match n {
            // no string is looked for across the two values of such a text
            Need::Words(Src::Text(t), l) if t.joined() && l.iter().any(|s| s.contains(&b'&')) => {}
            Need::Words(src, l) => {
                if let (Some(at), Some(groups)) = (self.names.src(src), lists[usize::from(src.text())].of(l)) {
                    let kind = if src.text() { Kind::TextWords } else { Kind::Words };
                    put(kind, at, groups);
                }
            }
            Need::BlankOr(name, l) => {
                if let (Some(b), Some(at), Some(groups)) = (bit(name), self.names.add(name), lists[0].of(l)) {
                    self.names.blank |= b;
                    put(Kind::BlankOr, at + FIXED, groups);
                }
            }
            Need::Long(src, n) => {
                if let Some(at) = self.names.src(src) {
                    push(Kind::Long, at, *n as u128);
                }
            }
            Need::Address(src) => {
                if let Some(at) = self.names.src(src) {
                    push(Kind::Address, at, 0);
                }
            }
            Need::Header(name) => bit(name).into_iter().for_each(|b| push(Kind::Header, 0, b.into())),
            Need::NoHeader(name) => bit(name).into_iter().for_each(|b| push(Kind::NoHeader, 0, b.into())),
            Need::Twice(name) => bit(name).into_iter().for_each(|b| push(Kind::Twice, 0, b.into())),
            Need::Lengths => {
                if let (Some(cl), Some(te)) = (bit(b"content-length"), bit(b"transfer-encoding")) {
                    self.names.number |= cl;
                    push(Kind::Lengths, cl.trailing_zeros() as usize, te.into());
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
            Need::Lookups => push(Kind::Lookups, 0, 0),
            Need::Control => push(Kind::Control, 0, 0),
            Need::Pair(n) => push(Kind::Pair, 0, *n as u128),
            Need::Bytes(n) => push(Kind::Bytes, 0, *n as u128),
            Need::NotWhole => push(Kind::NotWhole, 0, 0),
            Need::Multipart => push(Kind::Multipart, 0, 0),
            Need::Proxy => push(Kind::Proxy, 0, 0),
            Need::NotPosted => push(Kind::NotPosted, 0, 0),
            Need::Any(_) => {} // above
        }
    }

    /// What of a request every rule's needs are held against.
    pub(crate) fn look<'a>(&'a self, q: &'a Asked<'a>, texts: &'a Texts) -> Seen<'a> {
        let mut s = Seen {
            q,
            texts,
            gates: self,
            there: 0,
            twice: 0,
            blank: 0,
            no_number: 0,
            bytes: 0,
            method: 0,
            first: [0; NAMES],
            words: [const { Cell::new(None) }; FIXED + NAMES],
            text: [const { Cell::new(None) }; TEXTS],
            near: Cell::new(None),
            control: Cell::new(None),
            multipart: Cell::new(None),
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
        // in any case, as the checks compare it; a rule's `when` is exact, and asked later
        for (i, m) in self.methods.iter().enumerate() {
            s.method |= u64::from(m.eq_ignore_ascii_case(q.method)) << i;
        }
        s
    }

    /// Which legs of rule `i` may match, a bit each; 0: it cannot.
    pub(crate) fn legs(&self, i: usize, s: &Seen) -> u16 {
        let (mut on, mut leg, mut holds) = (0, None, true);
        let mut steps = &self.steps[self.from[i] as usize..self.from[i + 1] as usize];
        while let [step, rest @ ..] = steps {
            steps = rest;
            if step.kind == Kind::Any {
                let (any, rest) = rest.split_at(step.data as usize);
                holds = holds && any.split(|s| s.kind == Kind::Or).any(|all| all.iter().all(|step| s.holds(step)));
                steps = rest;
            } else if step.kind == Kind::Leg {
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
            Src::Body => 6,
            Src::Facts => 7,
            Src::Text(t) => TEXT + *t as usize,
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
    all: Vec<(&'a Vec<Vec<u8>>, Groups)>,
    /// what each group looks for
    put: Vec<Vec<&'a [u8]>>,
}

impl<'a> Lists<'a> {
    /// Those looked for in the texts, or those in everything else.
    fn new(rules: &'a [Needs], text: bool) -> Lists<'a> {
        let needs = rules.iter().flat_map(|r| r.all.iter().chain(r.legs.iter().flatten()));
        let room = if text { TEXT_GROUPS } else { GROUPS };
        let mut all: Vec<(&Vec<Vec<u8>>, Groups)> = Vec::new();
        for n in needs {
            n.lists(text, &mut |l| {
                if !all.iter().any(|a| a.0 == l) && all.len() < room {
                    all.push((l, Groups::default()));
                }
            });
        }
        let usual = Usual::new();
        // The strings that share a group look like any mix of them, and one of a single
        // byte lets the others in with their first: so none of less than four bytes
        // shares one with a longer, while there is room for that.
        let parts = |l: &'a [Vec<u8>], of: &dyn Fn(&'a [u8]) -> &'a [u8]| {
            let mut at: Vec<&[u8]> = l.iter().map(|s| of(s)).collect();
            at.sort_by_key(|s| (s.len(), *s));
            at.dedup();
            at.chunk_by(|a, b| a.len() == b.len()).map(<[_]>::to_vec).collect::<Vec<_>>()
        };
        let mut put: Vec<(usize, usize, Vec<&[u8]>)> = Vec::new();
        for (i, (l, _)) in all.iter().enumerate() {
            // the bytes that tell most of each string, or, where all of them begin alike
            // (`on…=`), its first: those of many strings together tell less than each
            let ways = [parts(l, &|s| usual.telling(s)), parts(l, &|s| &s[..s.len().min(4)])];
            let wrong = |p: &[Vec<&[u8]>]| p.iter().flat_map(|p| p.chunks(8)).map(Usual::mistaken).sum::<usize>();
            let mut best = ways.into_iter().min_by_key(|p| wrong(p)).unwrap_or_default();
            if put.len() + best.len() + (all.len() - i - 1) > room {
                best = vec![best.concat()];
            }
            put.extend(best.into_iter().map(|p| (i, Usual::mistaken(&p), p)));
        }
        // what room is left: two of the one that misleads most
        while put.len() < room {
            let shared = put.iter_mut().filter(|p| p.2.len() > 1);
            let Some(most) = shared.max_by_key(|p| (p.1, p.2.len())) else {
                break;
            };
            let half = most.2.split_off(most.2.len() / 2);
            let i = most.0;
            most.1 = Usual::mistaken(&most.2);
            put.push((i, Usual::mistaken(&half), half));
        }
        for (group, (i, ..)) in put.iter().enumerate() {
            all[*i].1[group / GROUPS] |= 1 << (group % GROUPS);
        }
        let put = put.into_iter().map(|p| p.2).collect();
        Lists { all, put }
    }

    fn of(&self, l: &Vec<Vec<u8>>) -> Option<Groups> {
        self.all.iter().find(|a| a.0 == l).map(|a| a.1)
    }
}

pub(crate) struct Seen<'a> {
    q: &'a Asked<'a>,
    texts: &'a Texts,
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
    /// the groups in a value that is no text, and those in each text
    words: [Cell<Option<u128>>; FIXED + NAMES],
    text: [Cell<Option<Groups>>; TEXTS],
    /// of all headers together, what [`near`] says
    near: Cell<Option<(bool, bool)>>,
    control: Cell<Option<bool>>,
    multipart: Cell<Option<bool>>,
    /// how long the longest value is, and whether one may be an address
    shape: [Cell<Option<(u32, bool)>>; FIXED + NAMES],
}

impl Seen<'_> {
    fn holds(&self, s: &Step) -> bool {
        match s.kind {
            Kind::Leg | Kind::Any | Kind::Or => true,
            Kind::NotWhole => {
                let len = |v: Option<&[u8]>| v.map_or(0, <[u8]>::len);
                len(self.q.query).max(len(self.q.body)) > self.q.body_budget
            }
            Kind::Multipart => self.multipart.get().unwrap_or_else(|| {
                let ct = || media(&content_type(self.q.headers)) == b"multipart/form-data";
                let sent = self.q.body.is_some_and(|b| !b.is_empty());
                let m = sent && self.q.method.eq_ignore_ascii_case(b"post") && ct();
                self.multipart.set(Some(m));
                m
            }),
            Kind::Proxy => no_client(self.q).is_some(),
            Kind::NotPosted => self.q.not_posted().is_some(),
            Kind::TextWords => {
                let [a, b] = self.within_text(usize::from(s.at) - TEXT);
                a & s.data | b & s.more != 0
            }
            Kind::Words => self.within(usize::from(s.at)) & s.data != 0,
            Kind::BlankOr => {
                let bit = 1 << (usize::from(s.at) - FIXED);
                self.there & bit == 0 || self.blank & bit != 0 || self.within(usize::from(s.at)) & s.data != 0
            }
            Kind::Long => u128::from(self.shape(usize::from(s.at)).0) >= s.data,
            Kind::Address => self.shape(usize::from(s.at)).1,
            Kind::Header => self.there & s.data as u64 != 0,
            Kind::NoHeader => self.there & s.data as u64 == 0,
            Kind::Twice => self.twice & s.data as u64 != 0,
            Kind::Method => self.method & s.data as u64 != 0,
            Kind::Lengths => self.there & s.data as u64 != 0 || (self.twice | self.no_number) & 1 << s.at != 0,
            Kind::Braces => self.near().0,
            Kind::Lookups => self.near().1,
            Kind::Control => {
                self.control.get().unwrap_or_else(|| {
                    let c = control(self.q.query.unwrap_or(b""), true);
                    self.control.set(Some(c));
                    c
                })
            }
            Kind::Pair => {
                let q = self.q.query.unwrap_or(b"");
                let value = |p: &[u8]| {
                    let v = memchr::memchr(b'=', p).map_or(&b""[..], |i| &p[i + 1..]);
                    v.len().saturating_sub(2 * memchr::memchr_iter(b'%', v).count())
                };
                q.len() as u128 > s.data && q.split(|&c| c == b'&').any(|p| p.len() as u128 > s.data && value(p) as u128 >= s.data)
            }
            Kind::Bytes => self.bytes as u128 >= s.data,
        }
    }

    fn near(&self) -> (bool, bool) {
        if let Some(n) = self.near.get() {
            return n;
        }
        let all = self.q.headers.iter().map(|(_, v)| near(v));
        let n = all.fold((false, false), |a, b| (a.0 | b.0, a.1 | b.1));
        self.near.set(Some(n));
        n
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
            6 => q.body,
            7 => q.facts,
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

    /// The groups that may have a string in a value that is no text.
    fn within(&self, src: usize) -> u128 {
        if let Some(w) = self.words[src].get() {
            return w;
        }
        let all = Cell::new(0);
        self.any(src, |v| {
            all.set(all.get() | self.gates.own.within(v)[0]);
            false
        });
        self.words[src].set(Some(all.get()));
        all.get()
    }

    /// The same of a text, by its number: of what it is made of, as it was sent, if
    /// nothing in that is encoded.
    fn within_text(&self, t: usize) -> Groups {
        if let Some(w) = self.text[t].get() {
            return w;
        }
        let words = &self.gates.text;
        let of = |t: Text| self.within_text(t as usize);
        let all = match Text::ALL[t].look(self.q, self.texts) {
            Look::In(t) => of(t),
            Look::Both(a, b) => {
                let (a, b) = (of(a), of(b));
                std::array::from_fn(|i| a[i] | b[i])
            }
            Look::Nowhere => words.within(b""),
            Look::Of(all) => {
                let mut held = [[0; TEXT_GROUPS / GROUPS]; 4];
                all.iter().for_each(|v| words.look(v, &mut held));
                words.end(held)
            }
        };
        self.text[t].set(Some(all));
        all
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
        g.legs(0, &g.look(&q, &Texts::default())) != 0
    }

    /// nginx takes capitals alone; the checks do not mind, so no gate may.
    #[test]
    fn a_method_in_any_case() {
        let g = one(vec![Need::Method(l(&["POST", "PUT"]))]);
        for (method, on) in [("POST", true), ("PoST", true), ("put", true), ("GET", false), ("POSTS", false), ("", false)] {
            let q = Asked { method: method.as_bytes(), ..Asked::default() };
            assert_eq!(g.legs(0, &g.look(&q, &Texts::default())) != 0, on, "{method}");
        }
    }

    #[test]
    fn strings_of_every_length() {
        for (s, yes, no) in [
            ("'", &["'", "a'", "'a", "a'b", "''"][..], &["", "a", "\""][..]),
            ("<?", &["<?", "a<?", "<?a", "<<?"], &["<", "?", "?<", "< ?"]),
            ("..%", &["..%", "a..%2f", "...%"], &["..", ".%", "..a%"]),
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
        let pair = one(vec![Need::Pair(4)]);
        let query = |q: &[u8]| pair.legs(0, &pair.look(&Asked { query: Some(q), ..Asked::default() }, &Texts::default())) != 0;
        assert_eq!([&b"=abc"[..], b"a&b&c&d", b"=ab%41", b"abcde", b"abcd=", b"=abcd", b"a&=ab%41d&b", b"%%%=abcd"].map(query),
            [false, false, false, false, false, true, true, true]);
        let shell = one(vec![Need::Braces]);
        assert_eq!(["() {", "a%28%29%20{", "(){", "%28"].map(|v| ask(&shell, "/", &[("x", v)])), [true, true, false, false]);
    }

    /// The groups of a text from the 129th on are looked for as the first are.
    #[test]
    fn many_lists_on_a_text() {
        let rule = |i: usize| Needs {
            all: vec![Need::Words(Src::Text(Text::Query), l(&[&format!("w{i:03}w")]))],
            legs: vec![vec![]],
        };
        let g = Gates::new(&(0..TEXT_GROUPS + 20).map(rule).collect::<Vec<_>>());
        for at in [0, 1, GROUPS - 1, GROUPS, GROUPS + 1, TEXT_GROUPS - 1] {
            let query = format!("a=w{at:03}w");
            let q = Asked { uri: Some(b"/"), query: Some(query.as_bytes()), ..Asked::default() };
            let on: Vec<usize> = (0..TEXT_GROUPS + 20).filter(|i| g.legs(*i, &g.look(&q, &Texts::default())) != 0).collect();
            // four bytes of a string are looked for (`w000`), and those without room run
            assert!(on.contains(&at) && on.iter().all(|i| *i >= TEXT_GROUPS || i / 10 == at / 10 || i % 100 == at % 100), "{at}: {on:?}");
            assert_eq!(on.iter().filter(|i| **i >= TEXT_GROUPS).count(), 20, "{at}: {on:?}");
        }
    }

    /// More lists than there is room for (and headers and methods before them): the rules run.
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
        let g = Gates::new(&(0..200).map(rule).collect::<Vec<_>>());
        let q = Asked {
            uri: Some(b"/"),
            ..Asked::default()
        };
        let on: Vec<u16> = (0..200).map(|i| g.legs(i, &g.look(&q, &Texts::default()))).collect();
        assert!(on[..GROUPS].iter().all(|n| *n == 0) && on[GROUPS..].iter().all(|n| *n == 1), "{on:?}");
    }
}
