//! The files both repositories have (CFM's `scripts/tests/fixtures/edge_tables.*`, `ipkey.txt`),
//! and what no file of the daemon's looks like.

use cfm_tables::{address, always_alone, client, keys, never_alone, Answer, Mode, Policy, Tables, UaAction, HEADER};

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
    assert_eq!(t.counts(), [Some(5), Some(8), Some(2), Some(2), Some(1), Some(2), Some(10), Some(2)]);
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
            "alone" | "proxy" | "count" => {
                let (a, yes) = (ip(f[2]), |y| if y { "yes".to_string() } else { "no".into() });
                let got = match f[0] {
                    "alone" => yes(always_alone(a) || t.alone(a).unwrap() && !never_alone(a)),
                    "proxy" => yes(t.proxy(a).unwrap()),
                    _ => client(a, Some(&t)).unwrap_or(f[2].into()),
                };
                assert_eq!(got, f[3], "{l}");
                n += 1;
                continue;
            }
            _ => panic!("{l}"),
        };
        assert_eq!(name(got), *f.last().unwrap(), "{l}");
        n += 1;
    }
    assert!(n > 95, "{n}");
}

/// An IPv6 client is its /64 exactly where CFM's ipkey says so: banned as that /64, every
/// address of ipkey.txt that has one is found by it, and no other is.
#[test]
fn the_shared_client_keys() {
    let mut n = 0;
    for l in include_str!("ipkey.txt").lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = l.split('\t').collect();
        let Some(a) = address(f[0].as_bytes()) else { continue };
        assert_eq!(client(a, None).unwrap_or(f[0].into()), f[1], "{l}");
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

/// The two lists of networks: only sorted, apart from each other, with no expiry and nothing past the length.
#[test]
fn networks() {
    let file = |alone: &[(u32, u32, u8)], six: &[(u128, u8)]| {
        let mut b = BIN[..HEADER].to_vec();
        b[72..].fill(0);
        (b[272], b[273]) = (1, 2);
        b[288..292].copy_from_slice(&(alone.len() as u32).to_le_bytes());
        b[292..296].copy_from_slice(&(six.len() as u32).to_le_bytes());
        for (a, exp, bits) in alone {
            b.extend([a.to_le_bytes(), exp.to_le_bytes(), [*bits, 0, 0, 0]].concat());
        }
        for (a, bits) in six {
            b.extend(a.to_be_bytes());
            b.extend([0, 0, 0, 0, *bits, 0, 0, 0]);
        }
        open(&seal(b))
    };
    let ten = 10 << 24;
    assert_eq!(file(&[], &[]).unwrap().alone(address(b"10.0.0.1").unwrap()), Some(false));
    for (v4, v6, ok) in [
        (&[(ten, 0, 8), (11 << 24, 0, 32)][..], &[][..], true),
        (&[(ten, 0, 8), (ten + 1, 0, 32)], &[], false), // inside
        (&[(ten, 0, 8), (ten, 0, 9)], &[], false),
        (&[(ten + 1, 0, 32), (ten, 0, 32)], &[], false),
        (&[(ten, 5, 8)], &[], false), // an expiry
        (&[(ten + 1, 0, 8)], &[], false),
        (&[(0, 0, 0)], &[(0, 0)], true),
        (&[(0, 0, 0), (ten, 0, 8)], &[], false),
        (&[], &[(1 << 127, 1), (3 << 126, 2)], false),
        (&[], &[(0, 1), (1 << 127, 1)], true),
    ] {
        let t = file(v4, v6);
        assert_eq!(t.is_ok(), ok, "{v4:?} {v6:?}");
    }
    let all = file(&[(0, 0, 0)], &[(0, 0)]).unwrap();
    for ip in ["0.0.0.0", "255.255.255.255", "::ffff:1.2.3.4", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"] {
        assert_eq!(all.alone(address(ip.as_bytes()).unwrap()), Some(true), "{ip}");
    }
    assert_eq!(client(address(b"2001:db8::1").unwrap(), Some(&all)), None);
}

/// CFM's own ids (internal/tlsfp wrote the file).
#[test]
fn the_shared_fingerprints() {
    let mut n = 0;
    for l in include_str!("tls_id.txt").lines().filter(|l| !l.starts_with('#')) {
        let (tuple, id) = l.rsplit_once('\t').unwrap();
        let got = keys::fingerprint(tuple.as_bytes(), |b| Some(sha256::digest(b)));
        assert_eq!(got.map_or("-".into(), |i| format!("{i:08x}")), id, "{l}");
        n += 1;
    }
    assert!(n >= 25, "{n}");
    assert_eq!(keys::fingerprint(b"1|TLSv1.3", |_| None), None);
}

/// CFM's own forms: the file its Go and its Lua run too.
#[test]
fn the_shared_user_agents() {
    fn plain(s: &str) -> Vec<u8> {
        let (mut out, b, mut i) = (Vec::new(), s.as_bytes(), 0);
        while i < b.len() {
            if b[i] != b'\\' {
                out.push(b[i]);
                i += 1;
                continue;
            }
            i += 2;
            out.push(match b[i - 1] {
                b'n' => 10,
                b'r' => 13,
                b't' => 9,
                b'v' => 11,
                b'f' => 12,
                b'x' => {
                    i += 2;
                    u8::from_str_radix(&s[i - 2..i], 16).unwrap()
                }
                c => c,
            });
        }
        out
    }
    let mut n = 0;
    for l in include_str!("ua_norm.txt").lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let (ua, want) = l.split_once('\t').unwrap();
        assert_eq!(keys::user_agent(&plain(ua)), plain(want), "{l}");
        n += 1;
    }
    assert!(n >= 30, "{n}");
}

#[test]
fn policies_and_user_agents() {
    let t = open(BIN).unwrap();
    // confirmed at 1700000000
    let now = 1_700_000_000;
    assert_eq!(t.policy(0x00ab00ff, now), Some(Some(Policy::Deny)));
    assert_eq!(t.policy(0xdeadbeef, 43), Some(Some(Policy::ChallengeV2)));
    assert_eq!(t.policy(0xdeadbeef, 44), Some(None)); // over
    assert_eq!(t.policy(1, now), Some(None));
    assert_eq!(t.policy(0x00ab00ff, now + 600), Some(Some(Policy::Deny)));
    assert_eq!(t.policy(0x00ab00ff, now + 601), None); // not believed any more
    assert_eq!(t.any_ua(), Some(true));
    assert_eq!(t.ua_rule(b"badbot", 8), Some(Some(UaAction::Block)));
    assert_eq!(t.ua_rule(b"badbot", 9), Some(None));
    assert_eq!(t.ua_rule(b"curl", 7), Some(Some(UaAction::Throttle)));
    assert_eq!(t.ua_rule(b"cur", 7), Some(None));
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
                    t.policy(0xdeadbeef, 5);
                    t.ua_rule(b"curl", 5);
                    for ip in ["10.0.0.1", "2001:db8:2:3::1", "ffff::"] {
                        let ip = address(ip.as_bytes()).unwrap();
                        (t.alone(ip), t.proxy(ip), client(ip, Some(&t)));
                    }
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
        ("another list", rec(336, &[1])),
        ("something next to the strings' length", rec(268, &[1])),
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
    assert_eq!(empty.counts(), [None; 8]);
    let ip = address(b"2001:db8:0:5::9").unwrap();
    assert_eq!((empty.alone(ip), empty.proxy(ip), client(ip, Some(&empty))), (None, None, Some("2001:db8:0:5::/64".into())));
    assert_eq!(empty.banned(address(b"1.2.3.4").unwrap(), 0), Answer::NotReported);
    assert_eq!(empty.locked_down(b"a", 0), Answer::NotReported);
    assert_eq!((empty.policy(1, 0), empty.any_ua(), empty.ua_rule(b"a", 0)), (None, None, None));
}
