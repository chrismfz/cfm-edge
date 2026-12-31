//! The answers that are kept, for all workers: a table of fixed places in shared memory. An answer has 4 places it can be in, by
//! its key's hash. When they are taken, the one that ends first goes. Read and changed only under a lock.

pub const WAYS: usize = 4;
/// How long an answer is good for.
pub const KEPT_MS: u64 = 90_000;
/// The longest that has room.
pub const TEXT: usize = 224;

/// Of the key: one that a client could make to be another's would give it that one's answer.
pub type Hash = [u8; 16];

/// Zeroed: free.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Place {
    hash: Hash,
    until: u64,
    len: u64,
    text: [u8; TEXT],
}

const _: () = assert!(size_of::<Place>() == 256);

impl Place {
    fn live(&self, now: u64) -> bool {
        // (as in `breaker`: another clock's)
        self.until > now && self.until - now <= KEPT_MS
    }
}

/// `places` has a power of two of them, [`WAYS`] at least.
fn set(places: usize, h: &Hash) -> core::ops::Range<usize> {
    let n = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]) as usize;
    let at = (n & (places / WAYS - 1)) * WAYS;
    at..at + WAYS
}

pub fn get(places: &[Place], h: &Hash, now: u64) -> Option<Vec<u8>> {
    let p = places.get(set(places.len(), h))?.iter().find(|p| p.hash == *h && p.live(now))?;
    p.text.get(..p.len as usize).map(<[u8]>::to_vec)
}

/// False: it is too long to be kept.
pub fn put(places: &mut [Place], h: &Hash, text: &[u8], now: u64) -> bool {
    if text.len() > TEXT {
        return false;
    }
    let set = set(places.len(), h);
    let Some(set) = places.get_mut(set) else { return false };
    let i = set.iter().position(|p| p.hash == *h).or_else(|| (0..WAYS).min_by_key(|&i| if set[i].live(now) { set[i].until } else { 0 }));
    let Some(p) = i.and_then(|i| set.get_mut(i)) else { return false };
    // (nothing is there while it changes: a worker may be killed in the middle)
    p.until = 0;
    p.hash = *h;
    p.len = text.len() as u64;
    p.text[..text.len()].copy_from_slice(text);
    p.until = now + KEPT_MS;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const FREE: Place = Place { hash: [0; 16], until: 0, len: 0, text: [0; TEXT] };

    fn h(set: u8, n: u8) -> Hash {
        let mut h = [n; 16];
        h[..8].fill(0);
        h[0] = set;
        h
    }

    #[test]
    fn kept_for_its_time() {
        let mut p = [FREE; 16];
        assert_eq!(get(&p, &[0; 16], 1), None);
        assert!(put(&mut p, &h(1, 1), b"one", 1000));
        assert_eq!(get(&p, &h(1, 1), 1000).as_deref(), Some(&b"one"[..]));
        assert_eq!(get(&p, &h(1, 1), 1000 + KEPT_MS - 1).as_deref(), Some(&b"one"[..]));
        assert_eq!(get(&p, &h(1, 1), 1000 + KEPT_MS), None);
        assert_eq!((get(&p, &h(1, 2), 1000), get(&p, &h(2, 1), 1000)), (None, None));
        // over another: the shorter text has none of the longer
        assert!(put(&mut p, &h(1, 1), b"2", 2000));
        assert_eq!(get(&p, &h(1, 1), 2000).as_deref(), Some(&b"2"[..]));
        assert!(put(&mut p, &h(1, 3), &[b'x'; TEXT], 2000) && !put(&mut p, &h(1, 3), &[b'x'; TEXT + 1], 2000));
        // a clock that began anew
        assert_eq!(get(&p, &h(1, 3), 5), None);
    }

    #[test]
    fn the_first_to_end_goes() {
        let mut p = [FREE; 16];
        for n in 1..=4 {
            put(&mut p, &h(2, n), &[n], 1000 + u64::from(n));
        }
        put(&mut p, &h(2, 9), b"9", 2000);
        assert_eq!(get(&p, &h(2, 1), 2000), None);
        for n in [2, 3, 4] {
            assert_eq!(get(&p, &h(2, n), 2000), Some(vec![n]));
        }
        assert_eq!(get(&p, &h(2, 9), 2000).as_deref(), Some(&b"9"[..]));
        // a place whose time is over goes before one that lives
        put(&mut p, &h(2, 10), b"a", 1003 + KEPT_MS);
        assert_eq!(get(&p, &h(2, 4), 1003 + KEPT_MS), Some(vec![4]));
    }
}
