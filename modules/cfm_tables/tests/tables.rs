//! The files both repositories have (CFM's `scripts/tests/fixtures/edge_tables.*`, `ipkey.txt`),
//! and what no file of the daemon's looks like.

use cfm_tables::{address, Answer, Mode, Tables, HEADER};

#[path = "../../cfm_waf/src/sha256.rs"]
mod sha256;

const BIN: &[u8] = include_bytes!("tables.bin");

fn open(b: &[u8]) -> Result<Tables, String> {
    Tables::open(b.to_vec(), |b| Some(sha256::digest(b)))
}

fn seal(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len() as u64;
    b[16..24].copy_from_slice(&n.to_le_bytes());
    b[40..72].fill(0);
    let s = sha256::digest(&b);
    b[40..72].copy_from_slice(&s);
    b
}

fn name(a: Answer) -> &'static str {
    match a {
        Answer::NotReported => "none",
        Answer::No => "no",
        Answer::Unsure => "unsure",
        Answer::Yes { mode: Mode::Log, wide: false } => "log",
        Answer::Yes { mode: Mode::Log, wide: true } => "log/64",
        Answer::Yes { mode: Mode::Enforce, wide: false } => "enforce",
        Answer::Yes { mode: Mode::Enforce, wide: true } => "enforce/64",
    }
}

#[test]
fn the_shared_questions() {
    let t = open(BIN).unwrap();
    assert_eq!((t.seq(), t.written()), (7, 1_700_000_005));
    assert_eq!(t.counts(), [Some(5), Some(8), Some(2), Some(2), Some(1), Some(2)]);
    let mut n = 0;
    for l in include_str!("tables.txt").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let now = f[1].parse().unwrap();
        let ip = |s: &str| address(s.as_bytes()).unwrap();
        let known = |s: &'static str| Some(s).filter(|s| *s != "-");
        let got = match f[0] {
            "ban" => t.banned(ip(f[2]), now),
            "revoked" => t.revoked(ip(f[2]), now),
            "lockdown" => t.locked_down(f[2].as_bytes(), now),
            "deny" => t.denied(
                ip(f[2]),
                known(l.split_whitespace().nth(3).unwrap()).map(|c| c.as_bytes().try_into().unwrap()),
                known(l.split_whitespace().nth(4).unwrap()).map(|a| a.parse().unwrap()),
                now,
            ),
            _ => panic!("{l}"),
        };
        assert_eq!(name(got), *f.last().unwrap(), "{l}");
        n += 1;
    }
    assert!(n > 45, "{n}");
}

/// An IPv6 client is its /64 exactly where CFM's ipkey says so: banned as that /64, every
/// address of ipkey.txt that has one is found by it, and no other is.
#[test]
fn the_shared_client_keys() {
    let mut n = 0;
    for l in include_str!("ipkey.txt").lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = l.split('\t').collect();
        let Some(a) = address(f[0].as_bytes()) else { continue };
        let core::net::IpAddr::V6(v6) = a else { continue };
        // a file with that /64 banned, whatever ipkey thinks of it
        let mut b = BIN[..HEADER].to_vec();
        b[72..HEADER].fill(0);
        (b[72], b[73]) = (1, 2);
        b[92..96].copy_from_slice(&1u32.to_le_bytes());
        b.extend((u128::from(v6) >> 64 << 64).to_be_bytes());
        b.extend([0, 0, 0, 0, 64, 0, 0, 0]);
        let got = name(open(&seal(b)).unwrap().banned(a, 0));
        assert_eq!(got == "enforce/64", f[1].ends_with("/64"), "{l}: {got}");
        n += 1;
    }
    assert!(n > 20, "{n}");
}

#[test]
fn addresses() {
    for s in ["", "unix:", "1.2.3", "1.2.3.4 ", "fe80::1%eth0", "\u{0}", "1.2.3.4:80"] {
        assert_eq!(address(s.as_bytes()), None, "{s:?}");
    }
    assert_eq!(address(b"\xff"), None);
}

/// A byte changed under a good checksum: refused, or another content; never a panic. And no
/// part of a file is one.
#[test]
fn every_byte() {
    let (good, mut refused) = (open(BIN).unwrap(), 0);
    for i in (0..BIN.len()).filter(|i| !(40..72).contains(i)) {
        for x in [1, 0x80, 0xff] {
            let mut b = BIN.to_vec();
            b[i] ^= x;
            assert!(open(&b).is_err(), "byte {i} past the checksum");
            let n = u64::from_le_bytes(b[16..24].try_into().unwrap());
            let mut s = seal(b);
            s[16..24].copy_from_slice(&n.to_le_bytes());
            match open(&s) {
                Err(_) => refused += 1,
                Ok(t) => {
                    for (ip, now) in [("203.0.113.9", 5), ("2001:db8::1", 5), ("0.0.0.0", 0)] {
                        let ip = address(ip.as_bytes()).unwrap();
                        t.banned(ip, now);
                        t.revoked(ip, now);
                        t.denied(ip, Some(*b"zz"), Some(64500), now);
                    }
                    t.locked_down(b"example.com", 5);
                }
            }
        }
    }
    assert!(refused > 1200, "{refused}");
    assert_eq!(good.seq(), 7);
    for n in 0..BIN.len() {
        assert!(open(&BIN[..n]).is_err(), "{n} bytes");
    }
}

/// What a file of the daemon's never has.
#[test]
fn refused() {
    let rec = |at: usize, v: &[u8]| {
        let mut b = BIN.to_vec();
        b[at..at + v.len()].copy_from_slice(v);
        seal(b)
    };
    let bans = HEADER;
    let two: Vec<u8> = [&BIN[bans + 8..bans + 16], &BIN[bans..bans + 8]].concat();
    for (what, b) in [
        ("out of order", rec(bans, &two)),
        ("twice", rec(bans + 8, &BIN[bans..bans + 8])),
        ("another list", rec(72 + 6 * 32 + 4, &[1])),
        ("a mode", rec(73, &[3])),
        ("a flag", rec(74, &[1])),
        ("absent with records", rec(72, &[0])),
        ("a count past the end", rec(72 + 16, &[0xff; 4])),
        ("more after the strings", seal([BIN, &[0u8][..]].concat())),
    ] {
        assert!(open(&b).is_err(), "{what}");
    }
    assert!(Tables::open(BIN.to_vec(), |_| None).is_err());
    let empty = {
        let mut b = BIN[..HEADER].to_vec();
        b[72..].fill(0);
        open(&seal(b)).unwrap()
    };
    assert_eq!(empty.counts(), [None; 6]);
    assert_eq!(empty.banned(address(b"1.2.3.4").unwrap(), 0), Answer::NotReported);
    assert_eq!(empty.locked_down(b"a", 0), Answer::NotReported);
}
