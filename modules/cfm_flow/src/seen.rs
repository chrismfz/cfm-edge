//! How many requests the WAF looked at, by hour and host: what its hits are a share of (CFM's `waf_insp_incr` in `cfm.lua`). In shared
//! memory, all 0 at first, for all workers together. The daemon is told the whole count of an hour each time, so one that is lost costs nothing.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::{AcqRel, Acquire, Relaxed, Release}};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::hash::{DefaultHasher, Hash, Hasher};

pub const HOST: usize = 253;
/// Places that are looked at for a host.
const NEAR: usize = 16;

/// Of a host and an hour. `mark`: 0 free, 1 being written, else the two's hash.
#[repr(C)]
pub struct Place {
    mark: AtomicU64,
    hour: AtomicU64,
    count: AtomicU64,
    len: AtomicU32,
    host: UnsafeCell<[u8; HOST]>,
}

// SAFETY: `host` is written only by who has set `mark` from what it was to 1, and read only where `mark` is a hash before and after
unsafe impl Sync for Place {}

fn mark(host: &[u8], hour: u64) -> u64 {
    let mut h = DefaultHasher::new();
    (host, hour).hash(&mut h);
    h.finish().max(2)
}

/// One more. False: there is no room for this host (of the last hours, with those near it).
pub fn count(all: &[Place], host: &[u8], hour: u64) -> bool {
    let host = &host[..host.len().min(HOST)];
    let m = mark(host, hour);
    if all.is_empty() {
        return false;
    }
    let near = || (0..NEAR.min(all.len())).map(|i| &all[(m as usize).wrapping_add(i) % all.len()]);
    if let Some(p) = near().find(|p| p.mark.load(Acquire) == m) {
        p.count.fetch_add(1, Relaxed);
        return true;
    }
    for p in near() {
        let was = p.mark.load(Acquire);
        // free, or of an hour that nobody tells of any more
        if was == 1 || was != 0 && p.hour.load(Relaxed) + 2 > hour {
            continue;
        }
        if p.mark.compare_exchange(was, 1, AcqRel, Relaxed).is_ok() {
            // SAFETY: this place is this caller's until `mark` says something else
            unsafe { (&mut *p.host.get())[..host.len()].copy_from_slice(host) };
            p.len.store(host.len() as u32, Relaxed);
            p.hour.store(hour, Relaxed);
            p.count.store(1, Relaxed);
            p.mark.store(m, Release);
            return true;
        }
    }
    false
}

/// Rows that the daemon is told at once: as many as CFM's Lua told it. It writes each to its database.
pub const ROWS: usize = 2000;

/// What the daemon is told of this hour and the one before, the hosts with the most requests first, in bodies of `most` bytes at the most.
pub fn bodies(all: &[Place], hour: u64, most: usize) -> Vec<String> {
    const HEAD: &str = "{\"rows\":[";
    // (two workers may each have begun a place for the same one: the daemon keeps the last row it hears, so it hears one)
    let mut rows: BTreeMap<(u64, Vec<u8>), u64> = BTreeMap::new();
    for p in all {
        let m = p.mark.load(Acquire);
        let (h, n, len) = (p.hour.load(Relaxed), p.count.load(Relaxed), p.len.load(Relaxed) as usize);
        if m < 2 || h > hour || h + 1 < hour || len > HOST {
            continue;
        }
        let mut host = [0; HOST];
        // SAFETY: bytes of shared memory; what another writes meanwhile is thrown away below
        unsafe { core::ptr::copy_nonoverlapping(p.host.get() as *const u8, host.as_mut_ptr(), len) };
        if p.mark.load(Acquire) != m || mark(&host[..len], h) != m {
            continue;
        }
        *rows.entry((h, host[..len].to_vec())).or_default() += n;
    }
    let mut o: Vec<String> = Vec::new();
    let mut rows: Vec<_> = rows.into_iter().collect();
    rows.sort_by_key(|(_, n)| core::cmp::Reverse(*n));
    for ((h, host), n) in rows.into_iter().take(ROWS) {
        let mut row = format!("{{\"hour_unix\":{},\"host\":", h * 3600);
        json(&mut row, &host);
        let _ = write!(row, ",\"count\":{n}}}");
        match o.last_mut().filter(|b| b.len() + row.len() + 3 <= most) {
            Some(b) => {
                b.push(',');
                b.push_str(&row);
            }
            None => o.push(format!("{HEAD}{row}")),
        }
    }
    o.iter_mut().for_each(|b| b.push_str("]}"));
    o
}

/// A text of JSON.
pub fn json(o: &mut String, b: &[u8]) {
    o.push('"');
    for c in String::from_utf8_lossy(b).chars() {
        match c {
            '"' | '\\' => o.extend(['\\', c]),
            c if c < ' ' => _ = write!(o, "\\u{:04x}", c as u32),
            c => o.push(c),
        }
    }
    o.push('"');
}

/// Is it a visitor who goes to a page (CFM's `cfm_pcw.lua`)? The headers as sent, empty where there is none.
pub fn goes_to_a_page(accept: &[u8], dest: &[u8], purpose: &[u8]) -> bool {
    let has = |s: &[u8], w: &[u8]| s.windows(w.len()).any(|x| x.eq_ignore_ascii_case(w));
    if has(purpose, b"prefetch") || has(purpose, b"prerender") {
        return false;
    }
    if dest.is_empty() { has(accept, b"text/html") } else { dest.eq_ignore_ascii_case(b"document") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(n: usize) -> Vec<Place> {
        // SAFETY: numbers and bytes, for which 0 is a value
        (0..n).map(|_| unsafe { core::mem::zeroed() }).collect()
    }

    #[test]
    fn by_hour_and_host() {
        let all = places(64);
        for _ in 0..3 {
            assert!(count(&all, b"a.gr", 100));
        }
        assert!(count(&all, b"", 100) && count(&all, b"a.gr", 101) && count(&all, b"b\"\\\x01", 101));
        let mut b = bodies(&all, 101, 16384);
        assert_eq!(b.len(), 1);
        let b = b.remove(0);
        for row in [r#"{"hour_unix":360000,"host":"a.gr","count":3}"#, r#"{"hour_unix":360000,"host":"","count":1}"#, r#"{"hour_unix":363600,"host":"a.gr","count":1}"#,
            r#""host":"b\"\\\u0001""#] {
            assert!(b.contains(row), "{row} {b}");
        }
        assert!(b.starts_with("{\"rows\":[{") && b.ends_with("}]}"));
        // an hour later the first is told no more
        assert!(!bodies(&all, 102, 16384).concat().contains("360000,"));
        assert!(bodies(&all, 103, 16384).is_empty());
    }

    #[test]
    fn no_room_and_old_places() {
        let all = places(8);
        let some = |h| (0..100).filter(|i| count(&all, format!("{i}.gr").as_bytes(), h)).count();
        assert_eq!((some(100), some(100), some(101), some(102)), (8, 8, 0, 8));
        assert!(!count(&[], b"a", 1));
        assert!(count(&all, &[b'a'; 400], 200));
        assert!(bodies(&all, 200, 16384)[0].contains(&"a".repeat(253)));
    }

    #[test]
    fn in_pieces() {
        let all = places(4096);
        (0..1000).for_each(|i| assert!(count(&all, format!("host-{i}.example").as_bytes(), 9)));
        let b = bodies(&all, 9, 4096);
        assert!(b.len() > 5 && b.iter().all(|b| b.len() <= 4096));
        assert_eq!(b.concat().matches("\"count\":1}").count(), 1000);
    }

    #[test]
    fn the_busiest_first() {
        let all = places(8192);
        (0..3000).for_each(|i| assert!(count(&all, format!("{i}.example").as_bytes(), 9)));
        (0..5).for_each(|_| assert!(count(&all, b"busy.example", 9)));
        let b = bodies(&all, 9, 16_000);
        assert!(b[0].starts_with("{\"rows\":[{\"hour_unix\":32400,\"host\":\"busy.example\",\"count\":5}"), "{}", b[0]);
        assert_eq!(b.concat().matches("\"host\":").count(), ROWS);
    }

    #[test]
    fn many_at_once() {
        let all = places(256);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| (0..20_000).for_each(|i| assert!(count(&all, [&b"a.gr"[..], b"b.gr", b"c.gr"][i % 3], 5))));
            }
        });
        let b = bodies(&all, 5, 1 << 20).concat();
        assert_eq!(b.matches("a.gr").count(), 1);
        let n: u64 = b.split("\"count\":").skip(1).map(|x| x.split('}').next().unwrap().parse::<u64>().unwrap()).sum();
        assert_eq!(n, 160_000);
    }

    #[test]
    fn pages() {
        for (accept, dest, purpose, is) in [("text/html,*/*", "", "", true), ("*/*", "", "", false), ("*/*", "Document", "", true), ("text/html", "iframe", "", false),
            ("text/html", "document", "Prefetch;prerender", false), ("", "", "", false)] {
            assert_eq!(goes_to_a_page(accept.as_bytes(), dest.as_bytes(), purpose.as_bytes()), is, "{accept} {dest} {purpose}");
        }
    }
}
