//! The sites that offer HTTP/3: `http3.policy` and `http3.asks` are CFM's
//! (`scripts/tests/fixtures/edge_http3.policy`, `edge_http3.asks`), whose own matcher answers the same.

use cfm_cache::Hosts;

#[path = "../../cfm_waf/src/sha256.rs"]
#[allow(dead_code)]
mod sha256;

#[test]
fn as_cfm_has_it() {
    let x = Hosts::open(include_bytes!("http3.policy"), |b| Some(sha256::digest(b))).unwrap();
    assert_eq!((x.seq(), x.written(), x.counts()), (7, 1_700_000_000, [5, 2, 0]));
    let asks: Vec<_> = include_str!("http3.asks").lines().map(|l| l.split_once(' ').unwrap()).collect();
    assert!(asks.len() > 20);
    for (want, host) in asks {
        assert_eq!(x.has(host.as_bytes()).to_string(), want, "{host}");
    }
}

fn sum(b: &[u8]) -> Option<[u8; 32]> {
    // any function of all bytes does here; CFM's file has the real one
    let mut h = [0u64; 4];
    for (i, c) in b.iter().enumerate() {
        h[i % 4] = h[i % 4].rotate_left(9).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(*c);
    }
    let mut out = [0; 32];
    out.chunks_mut(8).zip(h).for_each(|(o, n)| o.copy_from_slice(&n.to_be_bytes()));
    Some(out)
}

fn made(rest: &str) -> Vec<u8> {
    let hex: String = sum(format!("3 1700000000\n{rest}").as_bytes()).unwrap().iter().map(|b| format!("{b:02x}")).collect();
    format!("CFMHTTP31 3 1700000000 {hex}\n{rest}").into_bytes()
}

fn list(rest: &str) -> Hosts {
    Hosts::open(&made(rest), sum).unwrap()
}

#[test]
fn a_name_and_all_below_one() {
    let x = list("h a.gr\nh *.b.gr\nend 2\n");
    for host in ["a.gr", "A.gr", "a.gr.", "a.gr:9043", "x.b.gr", "X.y.B.gr", "x.b.gr:443"] {
        assert!(x.has(host.as_bytes()), "{host}");
    }
    for host in ["", ".", "www.a.gr", "xa.gr", "a.gr.evil.com", "b.gr", "xb.gr", "x.b.gr.evil.com", "[::1]", "*.c.gr"] {
        assert!(!x.has(host.as_bytes()), "{host}");
    }
    assert_eq!((x.seq(), x.written(), x.counts()), (3, 1_700_000_000, [1, 1, 0]));
}

#[test]
fn none_is_none() {
    let x = list("end 0\n");
    assert!(x.is_empty() && !x.has(b"a.gr"));
    assert!(!Hosts::default().has(b"a.gr"));
}

#[test]
fn a_line_it_cannot_read_is_left_out() {
    let long = "a".repeat(256);
    let x = list(&format!("h a.gr\nx b.gr\nh \nh *\nh *.\nh *c.gr\nh d.*.gr\nh e?.gr\nh [f].g*r\nh UP.gr\nh g h\nh {long}\nend 12\n"));
    assert_eq!(x.counts(), [1, 0, 11]);
    for host in ["b.gr", "xc.gr", "d.x.gr", "ex.gr", "up.gr", "g h", "any.gr", long.as_str()] {
        assert!(!x.has(host.as_bytes()), "{host}");
    }
}

#[test]
fn a_damaged_file_is_refused() {
    let whole = made("h a.gr\nend 1\n");
    assert!(Hosts::open(&whole, sum).is_ok());
    for n in 0..whole.len() {
        assert!(Hosts::open(&whole[..n], sum).is_err(), "cut at {n}");
        let mut other = whole.clone();
        other[n] ^= 1;
        assert!(Hosts::open(&other, sum).is_err(), "changed at {n}");
    }
    for rest in ["", "\n", "end 1\n", "h a.gr\nend 2\n", "h a.gr\nend 1\nh b.gr\n", "end 0\nend 0\n", "h a.gr\nend 1"] {
        assert!(Hosts::open(&made(rest), sum).is_err(), "{rest:?}");
    }
    assert!(Hosts::open(&whole, |_| None).is_err());
}
