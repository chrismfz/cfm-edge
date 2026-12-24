//! The fixtures are tables CFM's Go wrote (`internal/edgegeo`) from small
//! made-up databases, each with the answers of its own `Lookup`: both
//! databases, one of them absent, and two prefixes that do not end at a byte
//! or at a /64 (`odd`). `.` in an answer is "not reported", `--` and `0` "no
//! record".

use cfm_geo::{Answer, Check, Field, View, HEADER};

const FIXTURES: [(&str, &[u8], &str); 4] = [
    ("both", include_bytes!("fixtures/both.bin"), include_str!("fixtures/both.txt")),
    ("country", include_bytes!("fixtures/country.bin"), include_str!("fixtures/country.txt")),
    ("asn", include_bytes!("fixtures/asn.bin"), include_str!("fixtures/asn.txt")),
    ("odd", include_bytes!("fixtures/odd.bin"), include_str!("fixtures/odd.txt")),
];

fn check(b: &[u8], budget: usize) -> Result<usize, String> {
    let mut c = Check::header(b, b.len() as u64)?;
    let mut steps = 1;
    while !c.step(b, budget)? {
        steps += 1;
        assert!(steps < 100_000, "never ends");
    }
    Ok(steps)
}

fn shown(a: Answer) -> String {
    let cc = match a.country {
        Field::NotReported => ".".to_string(),
        Field::NoRecord => "--".to_string(),
        Field::Value(c) => String::from_utf8(c.to_vec()).unwrap(),
    };
    let asn = match a.asn {
        Field::NotReported => ".".to_string(),
        Field::NoRecord => "0".to_string(),
        Field::Value(n) => n.to_string(),
    };
    format!("{cc} {asn}")
}

#[test]
fn answers_as_the_daemon() {
    for (name, table, answers) in FIXTURES {
        assert_eq!(check(table, usize::MAX), Ok(1), "{name}");
        let v = View::open(table).unwrap();
        let mut n = [0; 2];
        for line in answers.lines() {
            let (ip, want) = line.split_once(' ').unwrap();
            let ip: Vec<u8> = (0..ip.len()).step_by(2).map(|i| u8::from_str_radix(&ip[i..i + 2], 16).unwrap()).collect();
            let got = match ip.len() {
                4 => v.lookup4(u32::from_be_bytes(ip[..].try_into().unwrap())),
                _ => v.lookup6(ip[..].try_into().unwrap()),
            };
            assert_eq!(shown(got.unwrap()), want, "{name}: {ip:x?}");
            n[(ip.len() == 16) as usize] += 1;
        }
        assert!(n[0] > 10 && n[1] > 400, "{name}: {n:?}");
    }
}

#[test]
fn says_what_it_was_made_of() {
    let v = View::open(FIXTURES[1].1).unwrap();
    assert_eq!((v.country().name(), v.country().build), ("MaxMind", 1_766_534_400));
    assert_eq!((v.asn().name(), v.asn().build), ("absent", 0));
    let c = v.counts();
    assert_eq!((c.ipv4, c.ipv6, c.pairs), (9, 8, 9));
}

/// However it is cut in steps, the answer is the same.
#[test]
fn a_check_in_steps() {
    let good = FIXTURES[0].1;
    let whole = View::open(good).unwrap().counts();
    let entries = 2 * (whole.ipv4 + whole.ipv6) + whole.pairs;
    for budget in 1..entries + 2 {
        assert_eq!(check(good, budget), Ok(entries.div_ceil(budget)), "{budget}");
    }
    let mut bad = good.to_vec();
    *bad.last_mut().unwrap() = 0; // the last pair's ASN: any number is good
    assert!(check(&bad, 3).is_ok());
    bad[good.len() - 5] = 1; // and its flags are not
    for budget in 1..entries + 2 {
        assert_eq!(check(&bad, budget), Err(format!("pair {}", whole.pairs - 1)));
    }
}

/// A bit wrong in the header is refused, but where the checksum or nobody
/// says what must be there.
#[test]
fn header_rules() {
    let good = FIXTURES[0].1;
    // (the prefixes in use, 232 to 303, are body_rules')
    for at in (0..232).chain(304..HEADER) {
        let mut b = good.to_vec();
        b[at] ^= 1;
        let free = matches!(at,
            12..=15 // the builder's revision
            | 40..=71 // the checksum: the caller's
            | 80..=151 | 160..=231 // a database's date, size and type
            | 424..=427); // the builder's count
        let kind = matches!(at, 72 | 152); // 1 ^ 1: absent, but with a date
        assert_eq!(check(&b, usize::MAX).is_ok(), free && !kind, "byte {at}");
    }
    for n in 0..good.len() {
        assert!(check(&good[..n], usize::MAX).is_err(), "cut at {n}");
        assert!(Check::header(good, n as u64).is_err(), "length {n}");
    }
}

#[test]
fn body_rules() {
    let good = FIXTURES[0].1;
    let c = View::open(good).unwrap().counts();
    let start4 = HEADER + 8 * c.ipv6;
    let val6 = start4 + 4 * c.ipv4;
    let val4 = val6 + 4 * c.ipv6;
    let pairs = val4 + 4 * c.ipv4;
    let no = (c.pairs as u32).to_le_bytes();
    let copy = |b: &mut Vec<u8>, from: usize, to: usize, n: usize| b.copy_within(from..from + n, to);
    type Edit<'a> = &'a dyn Fn(&mut Vec<u8>);
    let cases: [(&str, Edit); 16] = [
        ("IPv6 range 0 is out of order", &|b| b[HEADER] = 1),
        ("IPv6 range 2 is out of order", &|b| copy(b, HEADER + 8, HEADER + 16, 8)),
        ("IPv4 range 0 is out of order", &|b| b[start4] = 1),
        ("IPv4 range 2 is out of order", &|b| copy(b, start4 + 4, start4 + 8, 4)),
        ("IPv6 range 1 names no pair", &|b| b[val6 + 4..val6 + 8].copy_from_slice(&no)),
        ("IPv4 range 1 names no pair", &|b| b[val4 + 4..val4 + 8].copy_from_slice(&no)),
        ("pair 1", &|b| b[pairs + 8..pairs + 10].copy_from_slice(b"g1")),
        ("pair 1", &|b| b[pairs + 8..pairs + 10].copy_from_slice(b"G\0")),
        ("pair 1", &|b| b[pairs + 10] = 1),
        ("prefix 0", &|b| b[232 + 16] = 97),
        ("prefix 0", &|b| b[232 + 17] = 4),
        ("prefix 0", &|b| b[232 + 16] = 0),
        ("prefix 0", &|b| b[232 + 15] = 1),
        ("prefix 0", &|b| b[232 + 18] = 1),
        ("prefix 1", &|b| copy(b, 232, 232 + 24, 24)),
        ("no database", &|b| b[72..232].fill(0)),
    ];
    for (want, edit) in cases {
        let mut b = good.to_vec();
        edit(&mut b);
        assert_eq!(check(&b, usize::MAX), Err(want.to_string()));
    }
    // a value of a database that is not there
    let country = FIXTURES[1].1;
    let mut b = country.to_vec();
    *b.last_mut().unwrap() = 1;
    let last = View::open(country).unwrap().counts().pairs - 1;
    assert_eq!(check(&b, usize::MAX), Err(format!("pair {last}")));
    // counts that overflow
    let mut b = good.to_vec();
    b[24..36].fill(0xff);
    assert!(check(&b, usize::MAX).is_err() && View::open(&b).is_none());
}
