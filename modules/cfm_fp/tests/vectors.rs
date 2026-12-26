//! The cases of CFM's cfm_ja4_test.lua (its edge-native/0004-client-hello-fingerprints), with its expected
//! values: the JA4s are tshark 4.4's of the same hellos, the qtp a separate
//! Python reading's.
mod common;
use cfm_fp::{compute, Fingerprint, Hello, MAX_HELLO};
use common::*;

const FRESH: &str = "t13d1514h2_8daaf6152771_bc9a4605e104";
const RESUMED: &str = "t13d1515h2_8daaf6152771_0ece2fe8a3fb";
const NO_HASH: &str = "000000000000";

fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap()
}

fn raw(ciphers: &[u8], extensions: &[u8], legacy_version: u16, quic: bool) -> Option<Fingerprint> {
    compute(&Hello { ciphers, extensions, legacy_version, sslv2: false, quic }, &sha256)
}

fn of(extensions: &[(u16, Vec<u8>)]) -> (String, String) {
    let f = raw(&chrome_ciphers(), &block(extensions), 0x0303, false).unwrap();
    assert_eq!(f.qtp, None);
    (text(&f.ja4), text(&f.ja4n))
}

fn with(more: &[(u16, &[u8])]) -> Vec<(u16, Vec<u8>)> {
    let mut e = chrome_extensions();
    e.extend(more.iter().map(|(t, d)| (*t, d.to_vec())));
    e
}

fn without(kind: u16) -> Vec<(u16, Vec<u8>)> {
    chrome_extensions().into_iter().filter(|e| e.0 != kind).collect()
}

#[test]
fn the_tests_sha256() {
    let hex = |s: &[u8]| sha256(s).unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn a_browser() {
    assert_eq!(of(&chrome_extensions()), (FRESH.into(), FRESH.into()));
    let mut reversed = chrome_extensions();
    reversed.reverse();
    assert_eq!(of(&reversed).0, FRESH);
}

#[test]
fn resumption_is_left_out_of_ja4n() {
    assert_eq!(of(&with(&[(41, &[0; 6])])), (RESUMED.into(), FRESH.into()));
    let (ja4, ja4n) = of(&with(&[(42, b""), (41, b"\0\0")]));
    assert_eq!((&ja4[..10], ja4n.as_str()), ("t13d1516h2", FRESH));
}

#[test]
fn extensions_openssl_does_not_know() {
    let (ja4, _) = of(&with(&[(28, b"\x40\x01"), (17613, b"\0\x03\x02h2")]));
    assert_eq!(&ja4[..10], "t13d1516h2");
    assert_ne!(ja4[24..], FRESH[24..]);
}

#[test]
fn the_first_part() {
    assert_eq!(&of(&without(0)).0[..4], "t13i");
    // the letter is the transport's, whatever the hello carries
    assert_eq!(&of(&with(&[(57, &[1, 2])])).0[..1], "t");
    let q = raw(&chrome_ciphers(), &block(&chrome_extensions()), 0x0303, true).unwrap();
    assert_eq!((text(&q.ja4), q.qtp), (format!("q{}", &FRESH[1..]), None));

    let alpn = |names: &[u8]| {
        let mut e = without(16);
        e.push((16, names.to_vec()));
        of(&e).0[8..10].to_string()
    };
    assert_eq!(&of(&without(16)).0[8..10], "00");
    assert_eq!(alpn(b"\0\x04\x03\x01ab"), "02"); // 0x01, 0x62
    assert_eq!(alpn(b"\0\x02\x01h"), "hh"); // one character is both ends
    for none in [&b""[..], b"\0\0", b"\0\x01\0", b"\0\x04\x04h2"] {
        assert_eq!(alpn(none), "00", "{none:?}");
    }

    let legacy = |v| text(&raw(&chrome_ciphers(), &block(&without(43)), v, false).unwrap().ja4)[1..3].to_string();
    for (v, is) in
        [(0x0304, "13"), (0x0303, "12"), (0x0302, "11"), (0x0301, "10"), (0x0300, "s3"), (2, "s2"), (0, "00"), (0x7f1c, "00")]
    {
        assert_eq!(legacy(v), is);
    }
    // a list that offers nothing
    let mut e = without(43);
    e.push((43, vec![2, 0, 0]));
    assert_eq!(&text(&raw(&chrome_ciphers(), &block(&e), 0x0301, false).unwrap().ja4)[1..3], "10");
}

#[test]
fn the_hashes_of_nothing() {
    let (no_sigalgs, _) = of(&without(13));
    assert_eq!(&no_sigalgs[6..8], "13");
    assert_ne!(&no_sigalgs[24..], NO_HASH);
    assert_eq!(of(&[]).0, format!("t12i150000_8daaf6152771_{NO_HASH}"));
    // GREASE alone, and 100 of a kind
    let f = raw(&u16s(&[0x0a0a, 0xfafa]), b"", 0x0303, false).unwrap();
    assert_eq!(text(&f.ja4), format!("t12i000000_{NO_HASH}_{NO_HASH}"));
    let f = raw(&u16s(&[0x1301; 100]), &block(&vec![(5, vec![]); 100]), 0x0303, false).unwrap();
    assert_eq!(&text(&f.ja4)[..10], "t12i999900");
}

#[test]
fn malformed() {
    let good = block(&chrome_extensions());
    assert_eq!(raw(b"", &good, 0x0303, false), None);
    assert_eq!(raw(b"\x13\x01\x13", &good, 0x0303, false), None);
    for tail in [&b"\0"[..], b"\0\x17\0", b"\0\x17\0\x09ab"] {
        assert_eq!(raw(&chrome_ciphers(), &[&good, tail].concat(), 0x0303, false), None, "{tail:?}");
    }
    let room = MAX_HELLO - chrome_ciphers().len() - good.len() - 4;
    for (n, read) in [(room, true), (room + 1, false)] {
        let e = block(&with(&[(21, &vec![0; n])]));
        assert_eq!(raw(&chrome_ciphers(), &e, 0x0303, false).is_some(), read);
    }
    let ciphers = chrome_ciphers();
    let quic = block(&with(&[(41, b""), (57, &params(&chromium_params()))]));
    let hello = Hello { ciphers: &ciphers, extensions: &quic, legacy_version: 0x0303, sslv2: false, quic: true };
    assert_eq!(compute(&Hello { sslv2: true, ..hello }, &sha256), None);
    // the nth hash fails: the three of the JA4s, then the qtp's two
    for n in 0..6 {
        let left = std::cell::Cell::new(n);
        let sum = |s: &[u8]| {
            left.set(left.get() - 1);
            if left.get() < 0 { None } else { sha256(s) }
        };
        let f = compute(&hello, &sum);
        assert_eq!((f.is_some(), f.is_some_and(|f| f.qtp.is_some())), (n >= 3, n >= 5), "{n}");
    }
}

fn qtp(body: &[u8]) -> Option<String> {
    let f = raw(&chrome_ciphers(), &block(&with(&[(57, body)])), 0x0303, true).unwrap();
    assert_eq!(&f.ja4[..1], b"q"); // it stands without the qtp
    f.qtp.map(|q| text(&q))
}

const CHROMIUM: &str = "12_2334d4173f3b_0d9afe9b2f6b";

#[test]
fn chromiums_parameters() {
    let like = |change: &dyn Fn(&mut Vec<(u64, Vec<u8>)>)| {
        let mut p = chromium_params();
        change(&mut p);
        qtp(&params(&p)).unwrap()
    };
    assert_eq!(like(&|_| ()), CHROMIUM);
    assert_eq!(like(&|p| p.reverse()), CHROMIUM);
    assert_eq!(like(&|p| p[12] = (31 * 9 + 27, vec![7; 10])), CHROMIUM);
    assert_eq!(like(&|p| p[12] = (31 * (1 << 40) + 27, vec![])), CHROMIUM);
    assert_eq!(like(&|p| p[12] = ((1 << 62) - 1 - ((1u64 << 62) - 1 - 27) % 31, vec![])), CHROMIUM);
    assert_eq!(like(&|p| p.push((0x3127, vec![0, 0, 0, 168]))), CHROMIUM);
    assert_eq!(like(&|p| p[8].1 = vec![1, 2, 3]), CHROMIUM); // a connection ID
    assert_eq!(like(&|p| p[11].1 = b"5AFFORIG".to_vec()), CHROMIUM); // text
    assert_eq!(like(&|p| p[9].1[4..8].copy_from_slice(&[42, 58, 74, 90])), CHROMIUM);

    for other in [like(&|p| p[2].1 = varint(15728641)), like(&|p| p[0].1 = vec![0xc0, 0, 0, 0, 0, 0, 0x75, 0x30])] {
        assert_eq!(other[..16], CHROMIUM[..16]);
        assert_ne!(other, CHROMIUM);
    }
    let more = like(&|p| p.push((0x0e, varint(4))));
    assert!(more.starts_with("13_") && more[3..15] != CHROMIUM[3..15]);
}

#[test]
fn firefoxs_parameters() {
    let p = [
        (0x01, varint(30000)),
        (0x04, varint(25165824)),
        (0x05, varint(12582912)),
        (0x06, varint(1048576)),
        (0x07, varint(1048576)),
        (0x08, varint(100)),
        (0x09, varint(100)),
        (0x0b, varint(20)),
        (0x0e, varint(8)),
        (0x0f, vec![9, 8, 7]),
        (0x11, vec![0, 0, 0, 1, 90, 186, 234, 234, 107, 51, 67, 207, 0, 0, 0, 1]),
        (0x1d, vec![]),
        (31 + 27, vec![0, 0]),
        (0x20, varint(65535)),
    ];
    assert_eq!(qtp(&params(&p)).as_deref(), Some("13_d8f8b118fe32_45d9b12ef9fb"));
}

#[test]
fn malformed_parameters() {
    for (bad, what) in [
        (vec![], "empty"),
        (vec![1, 2], "a value shorter than its length"),
        (vec![1], "an id without a length"),
        (vec![192, 0, 0], "a truncated 8-byte id"),
        ([param(1, &varint(30000)), param(1, &varint(30000))].concat(), "a repeated parameter"),
        (param(0x11, &[0, 0, 0, 1, 0]), "version_information not in 4-byte versions"),
        (param(31 * 3 + 27, b""), "GREASE alone"),
        (vec![1, 192, 0, 0, 1, 0, 0, 0, 0], "a length past 2^32"),
    ] {
        assert_eq!(qtp(&bad), None, "{what}");
    }
    let none = qtp(&param(0x0f, b"")).unwrap(); // no parameter read by value
    assert!(none.starts_with("01_") && none.ends_with(NO_HASH));
}
