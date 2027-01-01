//! The clients whose TLS connections ended without a request (ngx_cfm's `cfm_stats`, NATIVE-STATUS.md): a table of fixed size in
//! shared memory, which its caller locks. It tells of the last five to ten minutes: two halves of five minutes, and
//! the older one goes as a whole. So whoever opens a few all day long never adds up to an attack.

use core::net::Ipv6Addr;

/// How a connection ended: the place in `Client::ends`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// with a request
    Used,
    /// without one
    Idle,
    /// in the handshake
    Failed,
}

pub const ENDS: [&str; 3] = ["used", "idle", "failed"];
const HALF: i64 = 300;
/// A client may stand in so many places of the table.
const WAYS: usize = 8;

/// IPv4 as it is mapped into IPv6, IPv6 its /64.
pub type Key = [u8; 16];

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Client {
    key: Key,
    /// by `End`, of the half `half` and of the one before; those with a request only since it is here
    ends: [[u32; ENDS.len()]; 2],
    /// 0: nobody's place
    half: i64,
    last: i64,
}

pub fn key(ip: Ipv6Addr) -> Key {
    let mut k = ip.octets();
    if ip.to_ipv4_mapped().is_none() {
        k[8..].fill(0);
    }
    k
}

impl Client {
    /// As it is at `now`: what is older is gone.
    fn at(mut self, now: i64) -> Client {
        let half = now / HALF;
        // (another worker's clock may be a moment behind this one's: what that one has counted stands)
        if half != self.half && half != self.half - 1 {
            self.ends = [[0; ENDS.len()], if half == self.half + 1 { self.ends[0] } else { [0; ENDS.len()] }];
            self.half = half;
        }
        self
    }

    fn sum(&self, end: End) -> u64 {
        u64::from(self.ends[0][end as usize]) + u64::from(self.ends[1][end as usize])
    }

    fn bad(&self) -> u64 {
        self.sum(End::Idle) + self.sum(End::Failed)
    }
}

fn places(len: usize, key: &Key) -> impl Iterator<Item = usize> + use<> {
    // FNV-1a: who fills one set pushes out only who stands there
    let h = key.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3));
    let set = (h ^ (h >> 32)) as usize % (len / WAYS).max(1);
    (0..WAYS).map(move |i| set * WAYS + i).filter(move |i| *i < len)
}

/// Whether the client may stand in the table. It is read without the lock: what is torn is at worst a count that is missed.
///
/// # Safety
/// `all` points to `len` clients, which another process may be writing.
pub unsafe fn known(all: *const Client, len: usize, key: &Key) -> bool {
    // SAFETY: as above; a place is below `len`
    places(len, key).any(|i| unsafe { (&raw const (*all.add(i)).key).read_volatile() } == *key)
}

/// One more. A client that is not there takes the place of the one with the least.
pub fn count(all: &mut [Client], key: &Key, end: End, now: i64) {
    let place = places(all.len(), key).find(|i| all[*i].half != 0 && all[*i].key == *key);
    let least = |i: &usize| (all[*i].at(now).bad(), all[*i].last);
    let Some(i) = place.or_else(|| places(all.len(), key).min_by_key(least)) else { return };
    let mut c = if place.is_some() { all[i].at(now) } else { Client { key: *key, half: now / HALF, ..Client::default() } };
    c.ends[0][end as usize] = c.ends[0][end as usize].saturating_add(1);
    c.last = now;
    all[i] = c;
}

/// What is told of one: its address (and whether that is a /64), its counts by `End`, and when there was last one.
pub struct Told {
    pub ip: Ipv6Addr,
    pub net: bool,
    pub ends: [u64; ENDS.len()],
    pub last: i64,
}

/// The `most` with the most connections that asked nothing.
pub fn worst(all: &[Client], now: i64, most: usize) -> Vec<Told> {
    let mut v: Vec<Client> = all.iter().filter(|c| c.half != 0).map(|c| c.at(now)).filter(|c| c.bad() > 0).collect();
    v.sort_by_key(|c| core::cmp::Reverse((c.bad(), c.last)));
    v.truncate(most);
    v.iter()
        .map(|c| {
            let ip = Ipv6Addr::from(c.key);
            Told { ip, net: ip.to_ipv4_mapped().is_none(), ends: [c.sum(End::Used), c.sum(End::Idle), c.sum(End::Failed)], last: c.last }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8) -> Key {
        key(std::net::Ipv4Addr::new(203, 0, a, b).to_ipv6_mapped())
    }
    const T: i64 = 6_000_000 * HALF;

    #[test]
    fn a_few_all_day_are_never_many() {
        let mut t = vec![Client::default(); 64];
        // one every two minutes for two days
        for i in 0..1440 {
            count(&mut t, &v4(1, 1), End::Idle, T + i * 120);
        }
        let now = T + 1440 * 120;
        for _ in 0..100 {
            count(&mut t, &v4(1, 2), End::Idle, now);
        }
        let w = worst(&t, now, 30);
        assert_eq!(w[0].ends, [0, 100, 0]);
        assert!(w[1].ends[1] <= 5, "{:?}", w[1].ends);
    }

    #[test]
    fn what_is_old_goes() {
        let mut t = vec![Client::default(); 64];
        count(&mut t, &v4(1, 1), End::Failed, T);
        count(&mut t, &v4(1, 1), End::Used, T + HALF);
        assert_eq!(worst(&t, T + HALF, 9)[0].ends, [1, 0, 1]);
        assert!(worst(&t, T + 2 * HALF, 9).is_empty(), "only one with a request is left of it");
        // a worker whose clock is a moment behind takes nothing away, and its own counts too
        count(&mut t, &v4(1, 2), End::Idle, T + HALF);
        count(&mut t, &v4(1, 2), End::Idle, T + HALF - 1);
        assert_eq!(worst(&t, T + HALF - 1, 9).iter().find(|c| c.ends[1] == 2).map(|c| c.ends), Some([0, 2, 0]));
        // and a clock that is set back breaks nothing
        count(&mut t, &v4(1, 1), End::Idle, T - 9 * HALF);
        assert_eq!(worst(&t, T - 9 * HALF, 9)[0].ends, [0, 1, 0]);
    }

    #[test]
    fn a_full_table_keeps_the_worst() {
        let mut t = vec![Client::default(); 64];
        for _ in 0..50 {
            count(&mut t, &v4(250, 9), End::Idle, T);
        }
        for i in 0..200 {
            for j in 0..250 {
                count(&mut t, &v4(i, j), End::Idle, T);
            }
        }
        assert_eq!(worst(&t, T, 1)[0].ends[1], 50);
        let known = |k: Key| unsafe { known(t.as_ptr(), t.len(), &k) };
        assert!(known(v4(250, 9)) && !known(v4(250, 1)));
        assert_eq!(worst(&t, T, 30).len(), 30);
    }

    #[test]
    fn a_v6_client_is_its_net() {
        let mut t = vec![Client::default(); 64];
        count(&mut t, &key("2001:db8:1:2::9".parse().unwrap()), End::Idle, T);
        count(&mut t, &key("2001:db8:1:2:7::1".parse().unwrap()), End::Idle, T);
        let w = worst(&t, T, 9);
        assert!(w.len() == 1 && w[0].net && w[0].ip.to_string() == "2001:db8:1:2::" && w[0].ends[1] == 2);
        assert!(!worst(&[], T, 9).iter().any(|_| true));
        count(&mut [], &v4(1, 1), End::Idle, T);
    }
}
