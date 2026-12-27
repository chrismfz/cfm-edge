//! The tokens both repositories have (tests/tokens.txt: cfm's Go and Lua read the same file),
//! and what only this reader says.
use cfm_clear::{check, hmac, mint, normalize_host, Bound, Verdict, MAX_TOKEN};

// the module gives the crate this one (modules/ngx_cfm/src/clear.rs)
#[allow(dead_code)]
#[path = "../../cfm_waf/src/sha256.rs"]
mod sha256;
use sha256::digest;

const NOW: i64 = 1_800_000_000;
const B: Bound = Bound { ip: b"203.0.113.7", host: b"www.example.test", scope: b"web", secret: b"0123456789abcdef" };

fn verdict(s: &str) -> Verdict {
    match s {
        "ok" => Verdict::Ok,
        "missing" => Verdict::Missing,
        "missing_secret" => Verdict::MissingSecret,
        "bad_sig" => Verdict::BadSig,
        "expired" => Verdict::Expired,
        "ip_mismatch" => Verdict::IpMismatch,
        "host_mismatch" => Verdict::HostMismatch,
        "scope_mismatch" => Verdict::ScopeMismatch,
        _ => panic!("{s}"),
    }
}

#[test]
fn the_shared_tokens() {
    let mut n = 0;
    for l in include_str!("tokens.txt").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&[u8]> = l.split('\t').map(|s| if s == "-" { &b""[..] } else { s.as_bytes() }).collect();
        let [want, name, now, ip, host, scope, secret, token] = f[..] else { panic!("{l}") };
        let s = |b| std::str::from_utf8(b).unwrap();
        let b = Bound { ip, host, scope, secret };
        assert_eq!(check(token, &b, s(now).parse().unwrap(), &digest), verdict(s(want)), "{}", s(name));
        n += 1;
    }
    assert!(n >= 35, "{n}");
}

#[test]
fn what_it_makes_it_takes() {
    for (ip, host, scope) in [
        ("203.0.113.7", "WWW.Example.test:443", "web"),
        ("2001:db8::7", "[2001:db8::1]:2083", "panel:2083"),
        ("1", "a\"b\\c\u{7f}\u{1}é", "/"),
    ] {
        let b = Bound { ip: ip.as_bytes(), host: host.as_bytes(), scope: scope.as_bytes(), secret: b"s" };
        let t = mint(&b, NOW + 10, b"nonce", &digest).unwrap();
        assert_eq!(check(&t, &b, NOW, &digest), Verdict::Ok);
        assert_eq!(check(&t, &b, NOW + 10, &digest), Verdict::Expired);
        // any one character changed, dropped or added is refused
        for i in 0..t.len() {
            let mut bad = t.clone();
            bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
            // the last character's spare bits say nothing
            if i + 1 < t.len() {
                assert_ne!(check(&bad, &b, NOW, &digest), Verdict::Ok, "{i}");
            }
            assert_ne!(check(&t[..i], &b, NOW, &digest), Verdict::Ok);
        }
    }
}

#[test]
fn it_makes_none() {
    assert!(mint(&Bound { secret: b"", ..B }, NOW, b"n", &digest).is_none());
    assert!(mint(&B, NOW, b"", &digest).is_none());
    assert!(mint(&B, 0, b"n", &digest).is_none());
    assert!(mint(&B, NOW, b" ", &digest).is_none());
    assert!(mint(&B, 1_000_000_000_000_000, b"n", &digest).is_none());
    let last = mint(&B, 999_999_999_999_999, b"n", &digest).unwrap();
    assert_eq!(check(&last, &B, NOW, &digest), Verdict::Ok);
    assert!(mint(&B, NOW, b"a|b", &digest).is_none());
    assert!(mint(&Bound { host: b"a|b", ..B }, NOW, b"n", &digest).is_none());
    assert!(mint(&Bound { host: &[b'a'; MAX_TOKEN], ..B }, NOW, b"n", &digest).is_none());
}

/// A payload signed with the right key, so that only its form can refuse it.
fn signed(form: &str) -> Vec<u8> {
    let mac = hmac(B.secret, format!("1|{}|203.0.113.7|www.example.test|web|n", NOW + 9).as_bytes(), &digest);
    let mac: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    let json = form
        .replace("$MAC", &mac)
        .replace("$REST", r#""ip":"203.0.113.7","host":"www.example.test","scope":"web","nonce":"n""#)
        .replace("$EXP", &(NOW + 9).to_string());
    // through mint's own base64: a token's text with this in place of its JSON
    b64(json.as_bytes())
}

fn b64(s: &[u8]) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: Vec<u8> = s.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)).collect();
    bits.chunks(6).map(|c| A[(c.iter().fold(0, |n, b| n << 1 | b) << (6 - c.len())) as usize]).collect()
}

#[test]
fn the_form_of_a_token() {
    let ok = |f: &str| check(&signed(f), &B, NOW, &digest);
    assert_eq!(ok(r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC"}"#), Verdict::Ok);
    assert_eq!(ok(" {\n\"v\" : \"1\" , \"exp\":$EXP,$REST,\"hmac\":\"$MAC\" }\r\n"), Verdict::Ok);
    for bad in [
        r#"{"v":1,"exp":$EXP,$REST,"hmac":"$MAC"}"#,
        r#"{"v":"1","exp":"$EXP",$REST,"hmac":"$MAC"}"#,
        r#"{"v":"1","exp":$EXP.0,$REST,"hmac":"$MAC"}"#,
        r#"{"v":"1","exp":0$EXP,$REST,"hmac":"$MAC"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":{}}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":null}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC",}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC"}x"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC""#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":"\ud800"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":"\q"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":"\ud83dx"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":"\ud83d\ud83d"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":"\ud83d\ue000"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":"\u00g0"}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":1000000000000000}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","x":true}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","Exp":1}"#,
        r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC","IP":"x"}"#,
        "{\"v\":\"1\",\"exp\":$EXP,$REST,\"hmac\":\"$MAC\",\"x\":\"a\nb\"}",
        " ",
        "{}",
    ] {
        assert_eq!(ok(bad), Verdict::BadSig, "{bad}");
    }
    let t = signed(r#"{"v":"1","exp":$EXP,$REST,"hmac":"$MAC"}"#);
    assert_eq!(check(&[&t[..], b"="].concat(), &B, NOW, &digest), Verdict::BadSig);
    assert_eq!(check(&vec![b'A'; MAX_TOKEN + 1], &B, NOW, &digest), Verdict::BadSig);
}

/// `\u` escapes, a pair of halves included, are the character they name.
#[test]
fn escapes_in_a_host() {
    let b = Bound { host: "a\u{1f600}\u{e9}".as_bytes(), ..B };
    let t = mint(&b, NOW + 9, b"n", &digest).unwrap();
    assert_eq!(check(&t, &b, NOW, &digest), Verdict::Ok);
    let mac = hmac(b.secret, "1|1800000009|203.0.113.7|a\u{1f600}\u{e9}|web|n".as_bytes(), &digest);
    let mac: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    let json = format!(
        r#"{{"v":"1","exp":1800000009,"ip":"203.0.113.7","host":"a\ud83d\uDE00\u00e9","scope":"web","nonce":"n","hmac":"{mac}"}}"#
    );
    assert_eq!(check(&b64(json.as_bytes()), &b, NOW, &digest), Verdict::Ok);
}

#[test]
fn a_time_before_the_epoch() {
    let ended = signed(r#"{"v":"1","exp":0,$REST,"hmac":"$MAC"}"#);
    assert_eq!(check(&ended, &B, -5, &digest), Verdict::Expired);
}

#[test]
fn hmac_is_rfc_4231() {
    let hex = |b: [u8; 32]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(hmac(b"Jefe", b"what do ya want for nothing?", &digest)),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex(hmac(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First", &digest)),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn hosts() {
    for (h, want) in [
        (" Example.TEST.:80 ", "example.test"),
        ("example.test..", "example.test"),
        ("example.test...", "example.test."),
        ("[::1]", "::1"),
        ("[::1", "[::1"),
        ("::1", "::1"),
        (":80", ""),
        ("", ""),
        ("  ", ""),
    ] {
        assert_eq!(normalize_host(h.as_bytes()), want.as_bytes(), "{h}");
    }
}
