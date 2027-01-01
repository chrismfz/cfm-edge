//! The POSTs that wait for their visitor to solve a challenge (NATIVE-FLOW.md, step 4), for all workers: a table of entries, and
//! blocks of memory that say themselves which entry they are of. Read and changed only under a lock.
//!
//! **A worker may be killed in the middle of anything here**: an entry counts from the moment its `serial` is written, last, and a
//! block is free when no entry that counts has its serial. Nothing is linked, so nothing can be left half linked.
//!
//! **A flood takes nothing from anybody but other POSTs that wait**: one client has [`PER_CLIENT`] at the most and one large one,
//! all large ones together half of the memory, and where there is no room the oldest goes.

/// How long one waits, where the node does not say (`CFM_POST_RESUME_TTL_SEC`), and the longest that it can.
pub const KEPT_MS: u64 = 90_000;
pub const LONGEST_MS: u64 = 3_600_000;
/// How many can wait where there are so many blocks. A small form has one block, and a large store more places than a token can name none.
pub fn entries(blocks: usize) -> usize {
    (blocks / 2).clamp(1, 1 << 20)
}

/// The longest body.
pub const BODY: usize = 512 << 10;
/// All of one: the body, and its address, its type and whose it is.
pub const ALL: usize = BODY + (64 << 10);
pub const BLOCK: usize = 4096;
/// More blocks than this: a large one.
const SMALL: usize = (64 << 10) / BLOCK + 1;
/// Of one client: many may sit behind one address.
pub const PER_CLIENT: usize = 16;

use core::sync::atomic::{Ordering, compiler_fence};

pub type Id = [u8; 16];
/// Its parts, in this order.
pub const PARTS: usize = 6;

/// What is kept.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Post<'a> {
    /// whose it is: nobody else gets it
    pub ip: &'a [u8],
    pub host: &'a [u8],
    /// the address as it was sent, and its path as nginx read it
    pub uri: &'a [u8],
    pub path: &'a [u8],
    pub ctype: &'a [u8],
    pub body: &'a [u8],
}

impl<'a> Post<'a> {
    fn parts(&self) -> [&'a [u8]; PARTS] {
        [self.ip, self.host, self.uri, self.path, self.ctype, self.body]
    }
}

/// What comes back.
pub struct Back {
    all: Vec<u8>,
    len: [u32; PARTS],
}

impl Back {
    pub fn post(&self) -> Post<'_> {
        let mut rest = &self.all[..];
        let mut p = [&[][..]; PARTS];
        for (p, &n) in p.iter_mut().zip(&self.len) {
            let (a, b) = rest.split_at(rest.len().min(n as usize));
            (*p, rest) = (a, b);
        }
        let [ip, host, uri, path, ctype, body] = p;
        Post { ip, host, uri, path, ctype, body }
    }
}

/// Zeroed: free.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// 0: it does not count
    serial: u64,
    until: u64,
    client: u64,
    id: Id,
    len: [u32; PARTS],
    blocks: u32,
    _pad: u32,
}

impl Entry {
    pub const FREE: Entry = Entry { serial: 0, until: 0, client: 0, id: [0; 16], len: [0; PARTS], blocks: 0, _pad: 0 };

    fn live(&self, now: u64) -> bool {
        // (a clock that began anew: another's)
        self.serial != 0 && self.until > now && self.until - now <= LONGEST_MS
    }

    fn large(&self) -> bool {
        self.blocks as usize > SMALL
    }
}

/// Which entry's it is, and its how manieth. Zeroed: free.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Owner {
    serial: u64,
    entry: u32,
    seq: u32,
}

impl Owner {
    pub const FREE: Owner = Owner { serial: 0, entry: 0, seq: 0 };
}

pub struct Store<'a> {
    /// the last serial that was given
    pub last: &'a mut u64,
    /// where to look for a free block first
    pub next: &'a mut u64,
    pub entries: &'a mut [Entry],
    /// as many as there are blocks in `bytes`
    pub owners: &'a mut [Owner],
    pub bytes: &'a mut [u8],
}

/// Who it counts for: an IPv4 address, or an IPv6 client's /64.
pub fn client(ip: &[u8]) -> u64 {
    match core::str::from_utf8(ip).ok().and_then(|s| s.parse().ok()) {
        Some(std::net::IpAddr::V4(a)) => 0xffff_0000_0000 | u64::from(u32::from(a)),
        Some(std::net::IpAddr::V6(a)) => match a.to_ipv4_mapped() {
            Some(a) => 0xffff_0000_0000 | u64::from(u32::from(a)),
            None => (u128::from(a) >> 64) as u64,
        },
        None => 0,
    }
}

/// `to` changes after all that was written before it, and before all that is written after.
fn written(to: &mut u64, v: u64) {
    compiler_fence(Ordering::SeqCst);
    // SAFETY: a reference
    unsafe { core::ptr::write_volatile(to, v) };
    compiler_fence(Ordering::SeqCst);
}

/// Why nothing came back.
#[derive(Debug, PartialEq)]
pub enum No {
    /// it is not there (any more), or somebody else's
    None,
    /// it is theirs, but not for this address: it stays
    Address,
}

impl Store<'_> {
    pub fn count(&self, now: u64) -> usize {
        self.entries.iter().filter(|e| e.live(now)).count()
    }

    /// The oldest that counts, of those that `of` takes.
    fn oldest(&self, of: impl Fn(&Entry) -> bool) -> Option<usize> {
        (0..self.entries.len()).filter(|&i| self.entries[i].serial != 0 && of(&self.entries[i])).min_by_key(|&i| self.entries[i].serial)
    }

    /// Blocks that no entry has: as many as are needed, or all that there are. It begins where it last ended, and looks no further than it must.
    fn free(&self, need: usize) -> Vec<usize> {
        let n = self.owners.len();
        let from = (*self.next as usize).min(n);
        let mut free = Vec::with_capacity(need);
        for i in (from..n).chain(0..from) {
            let o = &self.owners[i];
            if o.serial == 0 || self.entries.get(o.entry as usize).is_none_or(|e| e.serial != o.serial) {
                free.push(i);
                if free.len() == need {
                    break;
                }
            }
        }
        free
    }

    /// How many blocks it takes. None: it is too long, now and always.
    fn needs(&self, p: &Post) -> Option<usize> {
        let total: usize = p.parts().iter().map(|p| p.len()).sum();
        let need = total.div_ceil(BLOCK).max(1);
        let all = self.owners.len();
        (!p.body.is_empty() && p.body.len() <= BODY && total <= ALL && need <= if need > SMALL { all / 2 } else { all }).then_some(need)
    }

    /// Would it be kept, were it asked for now? A small one makes others go; a large one only its own kind.
    pub fn fits(&self, p: &Post, now: u64) -> bool {
        let Some(need) = self.needs(p) else { return false };
        let small: usize = self.entries.iter().filter(|e| e.live(now) && !e.large()).map(|e| e.blocks as usize).sum();
        need <= SMALL || small + need <= self.owners.len()
    }

    /// Keeps it. Its place, for `take`, and how many that still counted had to go for it. None: there is no room, or it is too long.
    pub fn keep(&mut self, p: &Post, id: Id, now: u64, most_ms: u64) -> Option<(usize, usize)> {
        let parts = p.parts();
        let need = self.needs(p)?;
        // one look at them all: most of the time that is all there is to it
        let who = client(p.ip);
        let large = need > SMALL;
        let (mut mine, mut my_large, mut all_large, mut place) = (0, 0, 0, None);
        for (i, e) in self.entries.iter_mut().enumerate() {
            if !e.live(now) {
                e.serial = 0;
                place = place.or(Some(i));
                continue;
            }
            mine += usize::from(e.client == who);
            if e.large() {
                my_large += usize::from(e.client == who);
                all_large += e.blocks as usize;
            }
        }
        let mut gone = 0;
        // its client's own: one large one, and so many
        while large && my_large > 0 {
            let i = self.oldest(|e| e.client == who && e.large())?;
            self.entries[i].serial = 0;
            all_large -= (self.entries[i].blocks as usize).min(all_large);
            (my_large, mine, gone, place) = (my_large - 1, mine - 1, gone + 1, Some(i));
        }
        while mine >= PER_CLIENT {
            let i = self.oldest(|e| e.client == who)?;
            self.entries[i].serial = 0;
            if self.entries[i].large() {
                all_large -= (self.entries[i].blocks as usize).min(all_large);
            }
            (mine, gone, place) = (mine - 1, gone + 1, Some(i));
        }
        // everybody's
        while large && all_large + need > self.owners.len() / 2 {
            let i = self.oldest(Entry::large)?;
            self.entries[i].serial = 0;
            all_large -= (self.entries[i].blocks as usize).min(all_large);
            (gone, place) = (gone + 1, Some(i));
        }
        let at = match place {
            Some(i) => i,
            None => {
                let i = self.oldest(|_| true)?;
                self.entries[i].serial = 0;
                gone += 1;
                i
            }
        };
        let mut blocks = self.free(need);
        while blocks.len() < need {
            // (a large one makes room only among its own kind; all that has to go goes before the blocks are looked through again)
            let mut more = blocks.len();
            while more < need {
                let i = self.oldest(|e| !large || e.large())?;
                more += (self.entries[i].blocks as usize).max(1);
                self.entries[i].serial = 0;
                gone += 1;
            }
            blocks = self.free(need);
        }
        // What a worker that is killed leaves behind is what was written by then, so the order counts: the serial is given before any
        // block has it (nobody gets it again), and the entry has it last.
        let serial = self.last.wrapping_add(1).max(1);
        written(self.last, serial);
        *self.next = blocks[need - 1] as u64 + 1;
        let mut rest = &parts[..];
        let mut from = 0;
        for (seq, &b) in blocks[..need].iter().enumerate() {
            self.owners[b] = Owner { serial, entry: at as u32, seq: seq as u32 };
            let mut to = self.bytes.get_mut(b * BLOCK..(b + 1) * BLOCK)?;
            while let Some((p, next)) = rest.split_first().filter(|_| !to.is_empty()) {
                let n = to.len().min(p.len() - from);
                let (a, b) = to.split_at_mut(n);
                a.copy_from_slice(&p[from..from + n]);
                (to, from) = (b, from + n);
                if from == p.len() {
                    (rest, from) = (next, 0);
                }
            }
        }
        let e = &mut self.entries[at];
        *e = Entry { until: now + most_ms.clamp(1, LONGEST_MS), client: who, id, len: parts.map(|p| p.len() as u32), blocks: need as u32, ..Entry::FREE };
        written(&mut e.serial, serial);
        Some((at, gone))
    }

    /// The one in this place with this id, if it is theirs: once. Anybody else's question leaves it where it is, and so does one
    /// for which `fits` says no.
    pub fn take(&mut self, at: usize, id: &Id, ip: &[u8], host: &[u8], now: u64, fits: impl Fn(&Post) -> bool) -> Result<Back, No> {
        let back = self.find(at, id, ip, host, now).ok_or(No::None)?;
        if !fits(&back.post()) {
            return Err(No::Address);
        }
        written(&mut self.entries[at].serial, 0);
        Ok(back)
    }

    fn find(&self, at: usize, id: &Id, ip: &[u8], host: &[u8], now: u64) -> Option<Back> {
        let e = *self.entries.get(at).filter(|e| e.live(now) && e.id == *id)?;
        let total: usize = e.len.iter().map(|&n| n as usize).sum();
        let need = e.blocks as usize;
        if total > ALL || need != total.div_ceil(BLOCK).max(1) {
            return None;
        }
        let mut place = vec![usize::MAX; need];
        for (i, o) in self.owners.iter().enumerate().filter(|(_, o)| o.serial == e.serial && o.entry as usize == at).take(need) {
            *place.get_mut(o.seq as usize)? = i;
        }
        // whose it is comes first: nothing more is read for anybody else
        let bytes = |n: usize| -> Option<Vec<u8>> {
            let mut all = Vec::with_capacity(n);
            for &b in &place[..n.div_ceil(BLOCK)] {
                let b = self.bytes.get(b.checked_mul(BLOCK)?..b.checked_add(1)?.checked_mul(BLOCK)?)?;
                all.extend_from_slice(&b[..b.len().min(n - all.len())]);
            }
            Some(all)
        };
        let (a, b) = (e.len[0] as usize, e.len[1] as usize);
        let owner = bytes(a + b)?;
        if owner[..a] != *ip || owner[a..] != *host {
            return None;
        }
        Some(Back { all: bytes(total)?, len: e.len })
    }
}

/// The token in the address: `n`, the place, the id. CFM's Lua makes others (32 hex digits).
pub fn token(at: usize, id: &Id) -> String {
    use core::fmt::Write;
    let mut t = format!("n{at:05x}");
    for b in id {
        let _ = write!(t, "{b:02x}");
    }
    t
}

pub const TOKEN: usize = 38;

pub fn read_token(t: &[u8]) -> Option<(usize, Id)> {
    let hex = |t: &[u8]| -> Option<usize> {
        t.iter().try_fold(0, |n, &c| match c {
            b'0'..=b'9' => Some(n * 16 + usize::from(c - b'0')),
            b'a'..=b'f' => Some(n * 16 + usize::from(c - b'a') + 10),
            _ => None,
        })
    };
    if t.len() != TOKEN || t[0] != b'n' {
        return None;
    }
    let mut id = [0; 16];
    for (i, t) in id.iter_mut().zip(t[6..].chunks_exact(2)) {
        *i = hex(t)? as u8;
    }
    Some((hex(&t[1..6])?, id))
}

/// The tokens in a query, the last first: a form on a page that itself came back this way has that one's in its address, in front.
pub fn tokens(args: &[u8]) -> impl Iterator<Item = (usize, Id)> + '_ {
    args.rsplit(|&c| c == b'&').filter_map(|a| read_token(a.strip_prefix(b"cfm_rt=")?))
}

/// The path of an address as it was sent.
pub fn raw_path(uri: &[u8]) -> &[u8] {
    &uri[..uri.iter().position(|c| matches!(c, b'?' | b'#')).unwrap_or(uri.len())]
}

/// The bodies that are kept: what a form or a script sends. A file that is sent alone is not.
pub fn type_is_kept(ctype: &[u8]) -> bool {
    let has = |w: &[u8]| ctype.windows(w.len()).any(|c| c.eq_ignore_ascii_case(w));
    has(b"application/x-www-form-urlencoded") || has(b"application/json") || has(b"text/plain") || has(b"multipart/form-data")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem {
        last: u64,
        next: u64,
        entries: Vec<Entry>,
        owners: Vec<Owner>,
        bytes: Vec<u8>,
    }

    impl Mem {
        fn new(entries: usize, blocks: usize) -> Mem {
            Mem { last: 0, next: 0, entries: vec![Entry::FREE; entries], owners: vec![Owner::FREE; blocks], bytes: vec![0xee; blocks * BLOCK] }
        }

        fn s(&mut self) -> Store<'_> {
            Store { last: &mut self.last, next: &mut self.next, entries: &mut self.entries, owners: &mut self.owners, bytes: &mut self.bytes }
        }
    }

    fn post<'a>(ip: &'a str, body: &'a [u8]) -> Post<'a> {
        Post { ip: ip.as_bytes(), host: b"a.example", uri: b"/%61?x=1", path: b"/a", ctype: b"text/plain", body }
    }

    fn id(n: u8) -> Id {
        [n; 16]
    }

    #[test]
    fn it_comes_back_once_and_to_its_owner() {
        let mut m = Mem::new(8, 512);
        for len in [1, 100, BLOCK - 40, BLOCK, BLOCK + 1, 70_000, BODY] {
            let body: Vec<u8> = (0..len).map(|i| (i * 7 + i / 251) as u8).collect();
            let p = post("192.0.2.1", &body);
            let (at, gone) = m.s().keep(&p, id(1), 1000, KEPT_MS).unwrap();
            assert_eq!(gone, 0);
            assert!(m.s().take(at, &id(1), b"192.0.2.2", b"a.example", 1000, |_| true).is_err());
            assert!(m.s().take(at, &id(1), b"192.0.2.1", b"b.example", 1000, |_| true).is_err());
            assert!(m.s().take(at, &id(1), b"192.0.2.1a", b".example", 1000, |_| true).is_err());
            assert!(m.s().take(at, &id(2), p.ip, p.host, 1000, |_| true).is_err());
            assert!(m.s().take(at + 1, &id(1), p.ip, p.host, 1000, |_| true).is_err());
            assert!(m.s().take(9999, &id(1), p.ip, p.host, 1000, |_| true).is_err());
            let b = m.s().take(at, &id(1), p.ip, p.host, 1000 + KEPT_MS - 1, |_| true).unwrap();
            assert_eq!(b.post(), p);
            assert!(m.s().take(at, &id(1), p.ip, p.host, 1000, |_| true).is_err());
            assert_eq!((m.s().count(1000), m.s().free(usize::MAX >> 40).len()), (0, 512));
        }
        let p = post("192.0.2.1", b"x");
        let (at, _) = m.s().keep(&p, id(1), 1000, KEPT_MS).unwrap();
        assert!(m.s().take(at, &id(1), p.ip, p.host, 1000 + KEPT_MS, |_| true).is_err());
        // a clock that began anew
        let (at, _) = m.s().keep(&p, id(1), 2 * LONGEST_MS, KEPT_MS).unwrap();
        assert!(m.s().take(at, &id(1), p.ip, p.host, 5, |_| true).is_err());
    }

    #[test]
    fn what_is_not_kept() {
        let mut m = Mem::new(8, 512);
        assert!(m.s().keep(&post("192.0.2.1", b""), id(1), 1, KEPT_MS).is_none());
        assert!(m.s().keep(&post("192.0.2.1", &vec![0; BODY + 1]), id(1), 1, KEPT_MS).is_none());
        let uri = vec![b'a'; 64 << 10];
        assert!(m.s().keep(&Post { uri: &uri, ..post("192.0.2.1", &vec![0; BODY]) }, id(1), 1, KEPT_MS).is_none());
        assert_eq!(m.s().count(1), 0);
        // too small a memory for a large one, and for any
        let mut m = Mem::new(8, 20);
        assert!(m.s().keep(&post("192.0.2.1", &[0; 100_000]), id(1), 1, KEPT_MS).is_none());
        assert!(m.s().keep(&post("192.0.2.1", &[0; 50_000]), id(1), 1, KEPT_MS).is_some());
    }

    #[test]
    fn a_client_has_so_many() {
        let mut m = Mem::new(64, 1024);
        let one = |m: &mut Mem, ip: &str, n: u8, body: &[u8]| m.s().keep(&post(ip, body), id(n), 1000 + u64::from(n), KEPT_MS).unwrap();
        let there = |m: &Mem, n: u8| m.entries.iter().any(|e| e.serial != 0 && e.id == id(n));
        for n in 0..PER_CLIENT as u8 {
            // (all of one /64)
            assert_eq!(one(&mut m, &format!("2001:db8::{n:x}"), n, b"x").1, 0);
        }
        one(&mut m, "2001:db8:0:1::1", 50, b"x");
        assert!(there(&m, 0));
        assert_eq!(one(&mut m, "2001:db8::ffff", 60, b"x").1, 1);
        assert!(!there(&m, 0) && there(&m, 1) && there(&m, 50) && there(&m, 60));
        // one large one, and it does not push out the small
        let big = vec![b'b'; 200_000];
        one(&mut m, "192.0.2.1", 70, b"x");
        one(&mut m, "192.0.2.1", 71, &big);
        one(&mut m, "192.0.2.1", 72, &big);
        assert!(there(&m, 70) && !there(&m, 71) && there(&m, 72));
    }

    #[test]
    fn a_flood_takes_from_its_own_kind() {
        // 16 MB: 4096 blocks
        let mut m = Mem::new(entries(4096), 4096);
        let small = vec![b's'; 60_000];
        let big = vec![b'b'; BODY];
        let mut now = 1000;
        let (at, _) = m.s().keep(&post("198.51.100.1", &small), id(200), now, KEPT_MS).unwrap();
        let mut gone = 0;
        for n in 0..200u32 {
            now += 1;
            gone += m.s().keep(&post(&format!("192.0.2.{}", n), &big), [n as u8; 16], now, KEPT_MS).unwrap().1;
        }
        // and the memory is what ends the small ones, not the places
        assert_eq!(m.entries.len(), 2048);
        // half of it is theirs, no more, and the small one is there
        let held: usize = m.entries.iter().filter(|e| e.serial != 0 && e.large()).map(|e| e.blocks as usize).sum();
        assert!(held <= 2048 && held > 1800 && gone > 180, "{held} {gone}");
        assert!(m.s().take(at, &id(200), b"198.51.100.1", b"a.example", now, |_| true).is_ok());
        // small ones may have all of it: then no large one gets in, and the oldest go
        for n in 0..600u32 {
            now += 1;
            m.s().keep(&post(&format!("10.0.{}.{}", n / 250, n % 250), &small), [9; 16], now, KEPT_MS).unwrap();
        }
        assert!(m.entries.iter().all(|e| !e.large() || e.serial == 0));
        assert!(m.s().keep(&post("192.0.2.1", &big), id(1), now, KEPT_MS).is_none());
        assert!(m.s().free(usize::MAX >> 40).len() < 16);
    }

    #[test]
    fn a_worker_that_was_killed() {
        let mut m = Mem::new(8, 64);
        let p = post("192.0.2.1", &[b'x'; 20_000]);
        let (at, _) = m.s().keep(&p, id(1), 1000, KEPT_MS).unwrap();
        // while it wrote another: its serial is given, and blocks name an entry that never counted
        m.last = 2;
        for i in 30..40 {
            m.owners[i] = Owner { serial: 2, entry: 1, seq: 3 };
        }
        assert_eq!(m.s().free(usize::MAX >> 40).len(), 64 - 5);
        // they are given again
        let q = post("192.0.2.9", &[b'y'; 50_000]);
        let (at2, _) = m.s().keep(&q, id(2), 1000, KEPT_MS).unwrap();
        assert_eq!(m.s().take(at, &id(1), p.ip, p.host, 1000, |_| true).unwrap().post(), p);
        assert_eq!(m.s().take(at2, &id(2), q.ip, q.host, 1000, |_| true).unwrap().post(), q);
        // an entry that says nonsense gives nothing, and does not crash
        let (at, _) = m.s().keep(&p, id(3), 1000, KEPT_MS).unwrap();
        for bad in [0, 1, 4, 6, u32::MAX] {
            m.entries[at].blocks = bad;
            assert!(m.s().take(at, &id(3), p.ip, p.host, 1000, |_| true).is_err());
        }
        m.entries[at].blocks = 5;
        m.entries[at].len[2] = u32::MAX;
        assert!(m.s().take(at, &id(3), p.ip, p.host, 1000, |_| true).is_err());
        for o in &mut m.owners {
            o.seq = u32::MAX;
        }
        m.entries[at].len[2] = 8;
        assert!(m.s().take(at, &id(3), p.ip, p.host, 1000, |_| true).is_err());
    }

    #[test]
    fn only_for_its_address() {
        let mut m = Mem::new(8, 64);
        let p = post("192.0.2.1", b"abc");
        let (at, _) = m.s().keep(&p, id(1), 1000, KEPT_MS).unwrap();
        let mut take = |path: &[u8]| m.s().take(at, &id(1), p.ip, p.host, 1000, |p| raw_path(p.uri) == path).map(|b| b.post() == p);
        assert_eq!((take(b"/a"), take(b""), take(b"/%61"), take(b"/%61")), (Err(No::Address), Err(No::Address), Ok(true), Err(No::None)));
        for (u, p) in [("/a?b#c", "/a"), ("/a#b?c", "/a"), ("?x", ""), ("/", "/"), ("", "")] {
            assert_eq!(raw_path(u.as_bytes()), p.as_bytes());
        }
    }

    #[test]
    fn what_fits_is_kept_and_nothing_else() {
        let (mut n, mut yes) = (0u64, 0);
        for seed in 0..40usize {
            let mut m = Mem::new(40, 64);
            for i in 0..60usize {
                let (who, len) = ((seed * 7 + i * 13) % 50, [1, 3000, 60_000, 70_000, 100_000, 125_000, 140_000][(seed + i * i) % 7]);
                let (ip, body) = (format!("192.0.2.{who}"), vec![b'x'; len]);
                let (p, now) = (post(&ip, &body), 1000 + n);
                let fits = m.s().fits(&p, now);
                assert_eq!(m.s().keep(&p, id(i as u8), now, KEPT_MS).is_some(), fits, "{seed} {i} {len}");
                n += 1;
                yes += u64::from(fits);
            }
        }
        assert!(yes > n / 3 && yes < n, "{yes} of {n}");
    }

    #[test]
    fn as_long_as_the_node_says() {
        let p = post("192.0.2.1", b"x");
        for (ms, last) in [(5_000, 5_000), (600_000, 600_000), (LONGEST_MS * 2, LONGEST_MS), (0, 1)] {
            let mut m = Mem::new(8, 64);
            let (at, _) = m.s().keep(&p, id(1), 1000, ms).unwrap();
            // there from the first moment, however long it is to stay
            assert_eq!(m.s().count(1000), 1);
            assert!(m.s().take(at, &id(1), p.ip, p.host, 1000 + last, |_| true).is_err());
            assert!(m.s().take(at, &id(1), p.ip, p.host, 1000 + last - 1, |_| true).is_ok());
        }
    }

    #[test]
    fn tokens_in_a_query() {
        let (a, b) = (token(3, &id(0xab)), token(511, &id(1)));
        assert_eq!((a.len(), read_token(a.as_bytes())), (TOKEN, Some((3, id(0xab)))));
        let all = |q: &str| tokens(q.as_bytes()).collect::<Vec<_>>();
        assert_eq!(all(&format!("cfm_rt={a}")), [(3, id(0xab))]);
        assert_eq!(all(&format!("x=1&cfm_rt={a}&y&cfm_rt={b}")), [(511, id(1)), (3, id(0xab))]);
        for q in ["", "cfm_rt=", "cfm_rt", "cfm_rt=0123456789abcdef0123456789abcdef", "xcfm_rt=n", "&&=&"] {
            assert_eq!(all(q), []);
        }
        for t in [a.to_uppercase(), a.replacen('n', "m", 1), format!("{a}0"), a.replace('b', "g"), a[1..].into()] {
            assert_eq!(all(&format!("cfm_rt={t}")), []);
        }
    }

    #[test]
    fn who_and_what() {
        assert_eq!(client(b"2001:db8::1"), client(b"2001:db8::ffff:1"));
        assert_ne!(client(b"2001:db8::1"), client(b"2001:db8:0:1::1"));
        assert_eq!(client(b"::ffff:192.0.2.1"), client(b"192.0.2.1"));
        assert_ne!(client(b"192.0.2.2"), client(b"192.0.2.1"));
        assert_eq!(client(b"unix:"), 0);
        for t in ["application/x-www-form-urlencoded; charset=UTF-8", "Application/JSON", "text/plain", "multipart/form-data; boundary=x"] {
            assert!(type_is_kept(t.as_bytes()));
        }
        for t in ["", "text/html", "application/octet-stream", "image/png"] {
            assert!(!type_is_kept(t.as_bytes()));
        }
    }
}
