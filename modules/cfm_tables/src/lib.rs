//! CFM's edge tables (NATIVE-TABLES.md): the file the cfm daemon writes with every list the
//! edge asks it for, checked whole and then answered from.
//!
//! The layout is CFM's `internal/edgetables/tables.go`, which says it field by field;
//! `tests/tables.bin` is a file it wrote, and both repositories have it. [`Tables::open`]
//! accepts only what the daemon would write: every record in order, every byte that means
//! nothing 0. What it accepted is then read through bounds checks only.
//!
//! An answer is [`Answer::NotReported`] when the file does not have the list, which is never
//! "not listed".

pub mod front;
pub mod said;
pub mod keys;
pub mod uploads;

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::cmp::Ordering;
use core::ops::Range;

const MAGIC: &[u8] = b"CFMTAB01";
pub const HEADER: usize = 512;
const SUM: Range<usize> = 40..72;
const LISTS: usize = 72;
const LIST: usize = 32;
/// The lists that came first; the strings' length stands after them, and the later ones after that.
const FIRST: usize = 6;
const STR: usize = LISTS + FIRST * LIST;
const LATER: usize = STR + 8;
const MAX_STRING: usize = 1024;

const BAN: usize = 0;
const DENY: usize = 1;
const FP: usize = 2;
const LOCK: usize = 3;
const REVOKED: usize = 4;
const UA: usize = 5;
const ALONE: usize = 6;
const PROXIES: usize = 7;
const N: usize = 8;

/// Each list's sections, by the size of a record.
const RECS: [&[usize]; N] = [&[8, 24], &[8, 8, 12, 24], &[12], &[12], &[8, 24], &[16], &[12, 24], &[12, 24]];

/// Where a list's part of the header is.
const fn entry(l: usize) -> usize {
    if l < FIRST { LISTS + l * LIST } else { LATER + (l - FIRST) * LIST }
}

/// How long a deny or a policy is believed after the daemon last had it: nobody could have
/// disarmed it since.
pub const BELIEVED: i64 = 600;

/// What the edge does with a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Log,
    Enforce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// the file does not have the list, or it is off, or too old to believe
    NotReported,
    No,
    /// `wide`: by the client's IPv6 /64, not by the address itself
    Yes { mode: Mode, wide: bool },
    /// a deny asks for a country or an ASN that is not known here
    Unsure,
}

/// What an operator armed for a fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Challenge = 1,
    ChallengeV2 = 2,
    Deny = 3,
}

/// What an emergency rule does with a user agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UaAction {
    Throttle = 1,
    Block = 2,
}

/// A checked file.
pub struct Tables {
    b: Vec<u8>,
    sec: [[Range<usize>; 4]; N],
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

fn v6_at(r: &[u8]) -> u128 {
    r.get(..16).and_then(|x| <[u8; 16]>::try_from(x).ok()).map_or(0, u128::from_be_bytes)
}

fn zero(b: Option<&[u8]>) -> bool {
    b.is_some_and(|b| b.iter().all(|&c| c == 0))
}

/// The first `bits` bits of an address of `width` bits, right-aligned in `a`.
fn masked(a: u128, bits: u8, width: u8) -> u128 {
    let off = u32::from(width.saturating_sub(bits));
    if off >= 128 {
        0
    } else {
        a >> off << off
    }
}

fn live(exp: u32, now: i64) -> bool {
    exp == 0 || i64::from(exp) > now
}

impl Tables {
    /// Checks a whole file and keeps it. `sha256` is the caller's.
    pub fn open(mut b: Vec<u8>, sha256: impl Fn(&[u8]) -> Option<[u8; 32]>) -> Result<Tables, String> {
        if b.len() < HEADER || &b[..8] != MAGIC {
            return Err("not an edge tables file".into());
        }
        if u32_at(&b, 8) != HEADER as u32 || u64_at(&b, 16) != b.len() as u64 {
            return Err(format!("a length of {} in a file of {} bytes", u64_at(&b, 16), b.len()));
        }
        let mut sum = [0; 32];
        sum.copy_from_slice(&b[SUM]);
        b[SUM].fill(0);
        if sha256(&b).ok_or("SHA-256 failed")? != sum {
            return Err("damaged: the checksum does not match".into());
        }
        if !zero(b.get(12..16)) || !zero(b.get(STR + 4..LATER)) || !zero(b.get(entry(N)..HEADER)) {
            return Err("a header with something this cfm-edge does not know".into());
        }

        // the places first: nothing is read past the end
        let mut sec: [[Range<usize>; 4]; N] = Default::default();
        let mut at = HEADER;
        for (l, sizes) in RECS.iter().enumerate() {
            let e = entry(l);
            let (there, mode) = (b[e], b[e + 1]);
            if there > 1 || mode > 2 || !zero(b.get(e + 2..e + 8)) {
                return Err(format!("list {l}: a mode or a flag this cfm-edge does not know"));
            }
            if there == 0 && !zero(b.get(e..e + LIST)) {
                return Err(format!("list {l} is absent and has something"));
            }
            for i in 0..4 {
                let n = u32_at(&b, e + 16 + 4 * i) as usize;
                let Some(&size) = sizes.get(i) else {
                    if n != 0 {
                        return Err(format!("list {l} counts a section it does not have"));
                    }
                    continue;
                };
                let end = n.checked_mul(size).and_then(|x| at.checked_add(x));
                let end = end.filter(|&x| x <= b.len()).ok_or_else(|| format!("list {l} ends after the file"))?;
                sec[l][i] = at..end;
                at = end;
            }
        }
        if u32_at(&b, STR) as usize != b.len() - at {
            return Err("the strings' length is not what is left".into());
        }
        let t = Tables { b, sec };
        let strings = &t.b[at..];

        for l in [BAN, REVOKED] {
            t.ascend(l, 0, |r| Some(u32_at(r, 0)))?;
            t.ascend(l, 1, |r| {
                let (a, bits) = (v6_at(r), r[20]);
                (matches!(bits, 64 | 128) && prefix_ok(r, 20, a, 128)).then_some((a, bits))
            })?;
        }
        t.ascend(DENY, 0, |r| {
            (r[..2].iter().all(u8::is_ascii_uppercase) && zero(r.get(2..4))).then_some([r[0], r[1]])
        })?;
        t.ascend(DENY, 1, |r| Some(u32_at(r, 0)).filter(|&n| n != 0))?;
        t.ascend(DENY, 2, |r| {
            let a = u32_at(r, 0);
            prefix_ok(r, 8, u128::from(a), 32).then_some((a, r[8]))
        })?;
        t.ascend(DENY, 3, |r| {
            let a = v6_at(r);
            prefix_ok(r, 20, a, 128).then_some((a, r[20]))
        })?;
        t.ascend(FP, 0, |r| {
            ((1..=3).contains(&r[8]) && r[9] <= 1 && zero(r.get(10..12))).then_some(u32_at(r, 0))
        })?;
        for l in [ALONE, PROXIES] {
            // networks apart from each other, so that one search finds the only one that can hold an address
            t.apart(l, 0, 32, 8, |r| u128::from(u32_at(r, 0)))?;
            t.apart(l, 1, 128, 20, v6_at)?;
        }
        // the strings, each where the one before it ended
        let mut used = 0;
        for (l, action) in [(LOCK, false), (UA, true)] {
            t.ascend(l, 0, |r| {
                let (off, n) = (u32_at(r, 0) as usize, u32_at(r, 4) as usize);
                let ok = off == used && (1..=MAX_STRING).contains(&n) && (!action || (1..=2).contains(&r[12]) && zero(r.get(13..16)));
                used = off.checked_add(n)?;
                strings.get(off..used).filter(|_| ok)
            })?;
        }
        if used != strings.len() {
            return Err("strings that belong to nothing".into());
        }
        Ok(t)
    }

    /// Every record of a section has a key, and each is above the one before.
    fn ascend<'a, K: PartialOrd>(&'a self, l: usize, i: usize, mut key: impl FnMut(&'a [u8]) -> Option<K>) -> Result<(), String> {
        let mut last = None;
        for r in self.b[self.sec[l][i].clone()].chunks_exact(RECS[l][i]) {
            let k = key(r);
            if k.is_none() || last.is_some() && k <= last {
                return Err(format!("list {l}, section {i}: a record that is not as the daemon writes it"));
            }
            last = k;
        }
        Ok(())
    }

    /// Every record of a section is a network with no end, above the one before and outside of it.
    fn apart(&self, l: usize, i: usize, width: u8, bits: usize, addr: impl Fn(&[u8]) -> u128) -> Result<(), String> {
        let mut last = None;
        self.ascend(l, i, |r| {
            let a = addr(r);
            let ok = prefix_ok(r, bits, a, width) && u32_at(r, bits - 4) == 0 && last.is_none_or(|end| a > end);
            last = Some(a | host_bits(r[bits], width));
            ok.then_some(a)
        })
    }

    /// The content number: another one is another content.
    pub fn seq(&self) -> u64 {
        u64_at(&self.b, 24)
    }

    /// When the daemon wrote the file, Unix seconds.
    pub fn written(&self) -> i64 {
        i64::try_from(u64_at(&self.b, 32)).unwrap_or(0)
    }

    /// How many records each list has, None for one that is not there: bans, denies,
    /// fingerprints, lockdowns, clearances, user agents, clients left alone, trusted proxies.
    pub fn counts(&self) -> [Option<usize>; N] {
        core::array::from_fn(|l| {
            let n = self.sec[l].iter().zip(RECS[l]).map(|(s, size)| s.len() / size).sum();
            (self.b.get(entry(l)) == Some(&1)).then_some(n)
        })
    }

    fn mode(&self, l: usize) -> Option<Mode> {
        match self.b.get(entry(l)..entry(l) + 2) {
            Some([1, 1]) => Some(Mode::Log),
            Some([1, 2]) => Some(Mode::Enforce),
            _ => None,
        }
    }

    /// The expiry of the record with this key.
    fn find<K: Ord>(&self, l: usize, i: usize, exp: usize, key: impl Fn(&[u8]) -> K, want: &K) -> Option<u32> {
        self.record(l, i, |r| key(r).cmp(want)).map(|r| u32_at(r, exp))
    }

    /// The record `order` finds equal; it says how a record's key stands to the one wanted.
    fn record(&self, l: usize, i: usize, order: impl Fn(&[u8]) -> Ordering) -> Option<&[u8]> {
        let (b, size) = (self.b.get(self.sec[l][i].clone())?, RECS[l][i]);
        let (mut lo, mut hi) = (0, b.len() / size);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let r = b.get(mid * size..(mid + 1) * size)?;
            match order(r) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Some(r),
            }
        }
        None
    }

    fn find6(&self, l: usize, i: usize, a: u128, bits: u8) -> Option<u32> {
        self.find(l, i, 16, |r| (v6_at(r), r[20]), &(masked(a, bits, 128), bits))
    }

    fn exact(&self, l: usize, ip: IpAddr, now: i64) -> bool {
        match ip {
            IpAddr::V4(a) => self.find(l, 0, 4, |r| u32_at(r, 0), &u32::from(a)),
            IpAddr::V6(a) => self.find6(l, 1, u128::from(a), 128),
        }
        .is_some_and(|e| live(e, now))
    }

    /// Is the client banned at the edge? By its address, or an IPv6 one's /64. Whether the
    /// request came through a proxy is the caller's question.
    pub fn banned(&self, ip: IpAddr, now: i64) -> Answer {
        let Some(mode) = self.mode(BAN) else {
            return Answer::NotReported;
        };
        let ip = ip.to_canonical();
        if self.exact(BAN, ip, now) {
            return Answer::Yes { mode, wide: false };
        }
        match ip {
            IpAddr::V6(a) if one_client(a) && self.find6(BAN, 1, u128::from(a), 64).is_some_and(|e| live(e, now)) => {
                Answer::Yes { mode, wide: true }
            }
            _ => Answer::No,
        }
    }

    /// Was this address' clearance taken back? The address as it is, never its /64.
    pub fn revoked(&self, ip: IpAddr, now: i64) -> Answer {
        match self.mode(REVOKED) {
            None => Answer::NotReported,
            Some(mode) if self.exact(REVOKED, ip.to_canonical(), now) => Answer::Yes { mode, wide: false },
            Some(_) => Answer::No,
        }
    }

    /// Does an operator's deny cover the client? `country`: two letters in any case, None
    /// unknown (a client the database has no record of is unknown too, as in CFM: the daemon
    /// has one of its own to ask). `asn`: None unknown, 0 no record.
    pub fn denied(&self, ip: IpAddr, country: Option<[u8; 2]>, asn: Option<u32>, now: i64) -> Answer {
        let Some(mode) = self.mode(DENY).filter(|_| self.believed(DENY, now)) else {
            return Answer::NotReported;
        };
        let (is, yes) = (|e: Option<u32>| e.is_some_and(|e| live(e, now)), Answer::Yes { mode, wide: false });
        // one search per prefix length there is; an operator arms a few
        let by_net = match ip.to_canonical() {
            IpAddr::V4(a) => (0..=32).rev().any(|bits| {
                let want = (masked(u128::from(u32::from(a)), bits, 32) as u32, bits);
                is(self.find(DENY, 2, 4, |r| (u32_at(r, 0), r[8]), &want))
            }),
            IpAddr::V6(a) => !self.sec[DENY][3].is_empty() && (0..=128).rev().any(|bits| is(self.find6(DENY, 3, u128::from(a), bits))),
        };
        if by_net {
            return yes;
        }
        let mut unsure = false;
        if !self.sec[DENY][0].is_empty() {
            match country {
                Some(cc) if is(self.find(DENY, 0, 4, |r| [r[0], r[1]], &cc.map(|c| c.to_ascii_uppercase()))) => return yes,
                Some(_) => (),
                None => unsure = true,
            }
        }
        if !self.sec[DENY][1].is_empty() {
            match asn {
                Some(n) if is(self.find(DENY, 1, 4, |r| u32_at(r, 0), &n)) => return yes,
                Some(_) => (),
                None => unsure = true,
            }
        }
        if unsure {
            Answer::Unsure
        } else {
            Answer::No
        }
    }

    /// The last network of a section of [`ALONE`] or [`PROXIES`] that begins at `end` or before, if any of it is
    /// not below `start`: they are apart, so no other can hold anything between the two.
    fn net(&self, l: usize, v6: bool, start: u128, end: u128) -> bool {
        let (i, width, bits) = if v6 { (1, 128, 20) } else { (0, 32, 8) };
        let addr = |r: &[u8]| if v6 { v6_at(r) } else { u128::from(u32_at(r, 0)) };
        let (b, size) = (self.b.get(self.sec[l][i].clone()).unwrap_or_default(), RECS[l][i]);
        let (mut lo, mut hi) = (0, b.len() / size);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if b.get(mid * size..(mid + 1) * size).is_some_and(|r| addr(r) <= end) { lo = mid + 1 } else { hi = mid }
        }
        lo.checked_sub(1).and_then(|n| b.get(n * size..lo * size)).is_some_and(|r| addr(r) | host_bits(r[bits], width) >= start)
    }

    fn in_net(&self, l: usize, ip: IpAddr) -> Option<bool> {
        self.mode(l)?;
        Some(match ip.to_canonical() {
            IpAddr::V4(a) => self.net(l, false, u32::from(a).into(), u32::from(a).into()),
            IpAddr::V6(a) => self.net(l, true, a.into(), a.into()),
        })
    }

    /// Does CFM leave this client alone: is it one of the node's own addresses, or on the operator's
    /// `IGNORE_IPS` / `IGNORE_NETS`? None: not reported. The caller asks [`always_alone`] and
    /// [`never_alone`] first.
    pub fn alone(&self, ip: IpAddr) -> Option<bool> {
        self.in_net(ALONE, ip)
    }

    /// Is this a trusted proxy's own address? None: not reported, which is not a no.
    pub fn proxy(&self, ip: IpAddr) -> Option<bool> {
        self.in_net(PROXIES, ip)
    }

    /// Whether an IPv6 client's /64 has an address in it that is left alone.
    fn alone_near(&self, a: Ipv6Addr) -> bool {
        let start = masked(a.into(), 64, 128);
        self.mode(ALONE).is_some() && self.net(ALONE, true, start, start | host_bits(64, 128))
    }

    /// Is the vhost in lockdown? `host` in CFM's one form: lower case, no port, no last dot.
    pub fn locked_down(&self, host: &[u8], now: i64) -> Answer {
        let Some(mode) = self.mode(LOCK) else {
            return Answer::NotReported;
        };
        match self.find_name(LOCK, host) {
            Some(r) if live(u32_at(r, 8), now) => Answer::Yes { mode, wide: false },
            _ => Answer::No,
        }
    }

    /// The policy armed for a fingerprint. None: not reported, or too old to believe;
    /// Some(None): none is.
    pub fn policy(&self, id: u32, now: i64) -> Option<Option<Policy>> {
        self.mode(FP).filter(|_| self.believed(FP, now))?;
        let r = self.record(FP, 0, |r| u32_at(r, 0).cmp(&id)).filter(|r| live(u32_at(r, 4), now));
        Some(r.and_then(|r| match r[8] {
            1 => Some(Policy::Challenge),
            2 => Some(Policy::ChallengeV2),
            3 => Some(Policy::Deny),
            _ => None,
        }))
    }

    /// Whether the operator armed any fingerprint's policy. False also where that is not reported.
    pub fn any_policy(&self) -> bool {
        self.mode(FP).is_some() && !self.sec[FP][0].is_empty()
    }

    /// Whether there is any user-agent rule. None: not reported.
    pub fn any_ua(&self) -> Option<bool> {
        self.mode(UA).map(|_| !self.sec[UA][0].is_empty())
    }

    /// The emergency rule of a user agent in its one form (`keys::user_agent`). None: not
    /// reported; Some(None): there is none.
    pub fn ua_rule(&self, ua: &[u8], now: i64) -> Option<Option<UaAction>> {
        self.mode(UA)?;
        let r = self.find_name(UA, ua).filter(|r| live(u32_at(r, 8), now));
        Some(r.map(|r| if r[12] == 1 { UaAction::Throttle } else { UaAction::Block }))
    }

    /// The record with this name.
    fn find_name(&self, l: usize, want: &[u8]) -> Option<&[u8]> {
        let strings = self.strings()?;
        self.record(l, 0, |r| {
            let off = u32_at(r, 0) as usize;
            strings.get(off..off + u32_at(r, 4) as usize).unwrap_or_default().cmp(want)
        })
    }

    fn strings(&self) -> Option<&[u8]> {
        self.b.get(self.sec[N - 1][RECS[N - 1].len() - 1].end..)
    }

    /// Whether the daemon had the list itself in the last `BELIEVED` seconds.
    fn believed(&self, l: usize, now: i64) -> bool {
        let at = i64::try_from(u64_at(&self.b, entry(l) + 8)).unwrap_or(0);
        now.saturating_sub(at) <= BELIEVED
    }
}

/// A prefix' length and padding, and that no bit is set after the length.
fn prefix_ok(r: &[u8], at: usize, a: u128, width: u8) -> bool {
    r[at] <= width && zero(r.get(at + 1..at + 4)) && masked(a, r[at], width) == a
}

/// The bits after a prefix of an address of `width` bits.
fn host_bits(bits: u8, width: u8) -> u128 {
    match u32::from(width.saturating_sub(bits)) {
        128.. => u128::MAX,
        n => (1 << n) - 1,
    }
}

/// Left alone with no list: the node itself (loopback), and IPv4's link-local, which nobody reaches it from.
pub fn always_alone(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_link_local(),
        IpAddr::V6(a) => a.is_loopback(),
    }
}

/// Never, whatever the list says: IPv6's link-local. Any host of the same network segment can
/// have any of them, the node's own ones too.
pub fn never_alone(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

/// What an address is counted and banned as (CFM's `internal/ipkey`), where that is not the address as it is
/// written: an IPv6 one's /64 where that is one client's, an IPv4 one written as IPv6 in its own form. With
/// `t`, for a count: not the /64 when it holds an address that is left alone, as no ban would take such a one.
pub fn client(ip: IpAddr, t: Option<&Tables>) -> Option<String> {
    let IpAddr::V6(a) = ip else { return None };
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(v4.to_string());
    }
    let wide = one_client(a) && !t.is_some_and(|t| t.alone_near(a));
    wide.then(|| format!("{}/64", Ipv6Addr::from(masked(a.into(), 64, 128))))
}

/// Whether the /64 of an address is one client's (CFM's `internal/ipkey`, whose fixture the
/// test runs): not loopback and the rest of ::/64, link-local, multicast, NAT64 (both), Teredo.
fn one_client(a: Ipv6Addr) -> bool {
    let s = a.segments();
    !(s[0] & 0xffc0 == 0xfe80
        || s[0] & 0xff00 == 0xff00
        || s[..4] == [0; 4]
        || s[..4] == [0x64, 0xff9b, 0, 0]
        || s[..3] == [0x64, 0xff9b, 1]
        || s[..2] == [0x2001, 0])
}

/// An address as nginx prints it; None for anything else ("unix:").
pub fn address(s: &[u8]) -> Option<IpAddr> {
    let s = core::str::from_utf8(s).ok()?;
    if let Ok(a) = s.parse::<Ipv4Addr>() {
        return Some(a.into());
    }
    s.parse::<Ipv6Addr>().ok().map(Into::into)
}
