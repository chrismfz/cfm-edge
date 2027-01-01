//! The pages that cannot be stored, remembered for all workers: nginx has no hit-for-pass, so every request for one would
//! wait for the one in flight (CFM's `cfm_cache.lua` has the reasons). A table of fixed places in shared memory. A page has 8
//! places it can be in, by its key's hash; when they are taken, the one asked about least lately goes, which costs its
//! page one more try. Read and changed only under a lock.

pub const WAYS: usize = 8;
/// How long a page that may not be stored is remembered, and one whose site is in trouble: as long as the lock would wait.
pub const MARK_MS: u64 = 60_000;
pub const SHORT_MS: u64 = 5_000;
/// The longest reason that has room: a cookie's `=` and its name.
const TEXT: usize = 28;

/// Of the key: one that a client could make to be another's would keep that one's page out of the cache.
pub type Hash = [u8; 16];

/// Zeroed: free.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Place {
    hash: Hash,
    until: u64,
    used: u64,
    len: u32,
    text: [u8; TEXT],
}

const _: () = assert!(size_of::<Place>() == 64);

impl Place {
    fn live(&self, now: u64) -> bool {
        // (one from a clock that began anew is none)
        self.until > now && self.until - now <= MARK_MS
    }
}

/// How long to remember a page whose answer may not be stored; None: not at all. `status`: the answer's. A 5xx, or a 4xx
/// about the request and not the page, never marks a page that has an old copy (`expired`): the copy is what helps, and any
/// client could provoke one.
pub fn lasts(status: u16, expired: bool) -> Option<u64> {
    match status {
        0..=99 => None,
        500.. | 400 | 405 | 406 | 408 | 411..=417 | 421 | 429 | 431 => (!expired).then_some(SHORT_MS),
        _ => Some(MARK_MS),
    }
}

/// Why, short. A cookie the site set is `=` and its name, never its value; one cut short ends in `.`, which no such
/// name has in it.
fn short(why: &[u8]) -> Vec<u8> {
    match why.strip_prefix(b"setcookie:").filter(|n| !n.is_empty()) {
        Some(name) if name.len() > TEXT - 1 => [b"=", &name[..TEXT - 2], b"."].concat(),
        Some(name) => [b"=", name].concat(),
        None => why[..why.len().min(24)].to_vec(),
    }
}

/// As the log line has it: `uncacheable:setcookie:PHPSESSID`.
fn long(short: &[u8]) -> Vec<u8> {
    match short.split_first() {
        None => b"uncacheable".to_vec(),
        Some((b'=', name)) => [b"uncacheable:setcookie:", name].concat(),
        Some(_) => [b"uncacheable:", short].concat(),
    }
}

/// `places` has a power of two of them, [`WAYS`] at least.
fn set(places: usize, h: &Hash) -> core::ops::Range<usize> {
    let n = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]) as usize;
    let at = (n & (places / WAYS - 1)) * WAYS;
    at..at + WAYS
}

/// Why this page is remembered; None: it is not.
pub fn get(places: &mut [Place], h: &Hash, now: u64) -> Option<Vec<u8>> {
    let at = set(places.len(), h);
    let p = places.get_mut(at)?.iter_mut().find(|p| p.hash == *h && p.live(now))?;
    p.used = now;
    p.text.get(..p.len as usize).map(long)
}

pub fn put(places: &mut [Place], h: &Hash, why: &[u8], now: u64, lasts: u64) {
    let at = set(places.len(), h);
    let Some(set) = places.get_mut(at) else { return };
    let i = set.iter().position(|p| p.hash == *h).or_else(|| (0..WAYS).min_by_key(|&i| if set[i].live(now) { (1, set[i].used) } else { (0, 0) }));
    let Some(p) = i.and_then(|i| set.get_mut(i)) else { return };
    let text = short(why);
    // (nothing is there while it changes: a worker may be killed in the middle)
    p.until = 0;
    p.hash = *h;
    p.used = now;
    p.len = text.len() as u32;
    p.text[..text.len()].copy_from_slice(&text);
    p.until = now + lasts.min(MARK_MS);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FREE: Place = Place { hash: [0; 16], until: 0, used: 0, len: 0, text: [0; TEXT] };

    fn h(set: u8, n: u8) -> Hash {
        let mut h = [n; 16];
        h[..8].fill(0);
        h[0] = set;
        h
    }

    /// The cases of CFM's cfm_cache_test.lua.
    #[test]
    fn how_long() {
        for s in [500, 502, 503, 504, 400, 405, 406, 408, 411, 412, 413, 414, 415, 416, 417, 421, 429, 431] {
            assert_eq!((lasts(s, false), lasts(s, true)), (Some(SHORT_MS), None), "{s}");
        }
        for s in [200, 206, 301, 302, 304, 401, 402, 403, 404, 407, 409, 410, 418, 422, 426, 428, 451] {
            assert_eq!((lasts(s, false), lasts(s, true)), (Some(MARK_MS), Some(MARK_MS)), "{s}");
        }
        assert_eq!((lasts(0, false), lasts(0, true)), (None, None));
    }

    #[test]
    fn what_is_said() {
        let said = |why: &[u8]| {
            let mut p = [FREE; 8];
            put(&mut p, &h(0, 1), why, 1, MARK_MS);
            String::from_utf8(get(&mut p, &h(0, 1), 1).unwrap()).unwrap()
        };
        assert_eq!(said(b"setcookie:PHPSESSID"), "uncacheable:setcookie:PHPSESSID");
        assert_eq!(said(b"status:404"), "uncacheable:status:404");
        assert_eq!(said(b"setcookie:"), "uncacheable:setcookie:");
        assert_eq!(said(b""), "uncacheable");
        let n = "n".repeat(40);
        assert_eq!(said(format!("setcookie:{n}").as_bytes()), format!("uncacheable:setcookie:{}.", &n[..26]));
        assert_eq!(said(format!("setcookie:{}", &n[..27]).as_bytes()), format!("uncacheable:setcookie:{}", &n[..27]));
        assert_eq!(said(n.as_bytes()), format!("uncacheable:{}", &n[..24]));
    }

    #[test]
    fn for_its_time() {
        let mut p = [FREE; 16];
        assert_eq!(get(&mut p, &[0; 16], 1), None);
        put(&mut p, &h(1, 1), b"a", 1000, SHORT_MS);
        assert!(get(&mut p, &h(1, 1), 1000 + SHORT_MS - 1).is_some());
        assert_eq!(get(&mut p, &h(1, 1), 1000 + SHORT_MS), None);
        put(&mut p, &h(1, 1), b"a", 100_000, MARK_MS);
        assert_eq!(get(&mut p, &h(1, 1), 5), None);
        assert_eq!((get(&mut p, &h(1, 2), 100_000), get(&mut p, &h(0, 1), 100_000)), (None, None));
    }

    #[test]
    fn the_least_used_goes() {
        let mut p = [FREE; 16];
        for n in 1..=8 {
            put(&mut p, &h(1, n), b"a", 1000 + u64::from(n), MARK_MS);
        }
        assert!(get(&mut p, &h(1, 1), 2000).is_some());
        put(&mut p, &h(1, 9), b"b", 2001, MARK_MS);
        assert_eq!(get(&mut p, &h(1, 2), 2002), None);
        for n in [1, 3, 4, 5, 6, 7, 8, 9] {
            assert!(get(&mut p, &h(1, n), 2002).is_some(), "{n}");
        }
        // again is the same place, and one whose time is over goes before one that lives
        put(&mut p, &h(1, 3), b"c", 2003, SHORT_MS);
        put(&mut p, &h(1, 10), b"d", 2003 + SHORT_MS, MARK_MS);
        assert_eq!(get(&mut p, &h(1, 3), 2003 + SHORT_MS), None);
        assert!(get(&mut p, &h(1, 1), 2003 + SHORT_MS).is_some());
    }
}
