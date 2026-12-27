//! Any bytes as the five values of a handshake and the request's protocol: no
//! panic, and a tuple is what CFM's daemon parses: seven fields, within the
//! bounds, nothing but the characters `clean` lets through, a cut list ending
//! in `TRUNC`. `tests/tls.rs` compares with the Lua.
#![no_main]
use cfm_fp::tls::{Tls, MAX_FIELD, MAX_TUPLE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // the fields end at a 0xff
    let mut f = data.splitn(6, |&b| b == 0xff);
    let mut next = || f.next().unwrap_or_default();
    let (protocol, alpn, http, reused, ciphers, curves) = (next(), next(), next(), next(), next(), next());
    let Some(t) = Tls::new(protocol, ciphers, curves, alpn, reused) else { return };
    let Some(v) = t.tuple(http) else { return };
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || b".-_:/,+".contains(b);
    assert!(v.len() <= MAX_TUPLE);
    assert!(v.iter().all(|b| *b == b'|' || allowed(b)));
    let fields: Vec<&[u8]> = v.split(|&b| b == b'|').collect();
    assert!(fields.len() == 7 && fields[0] == b"1" && !fields[1].is_empty());
    assert!(fields.iter().all(|f| f.len() <= MAX_FIELD));
    // a list is all there, or says that it is not
    for (now, sent) in [(fields[2], ciphers), (fields[3], curves)] {
        let all = sent.iter().filter(|b| allowed(b)).count();
        assert!(now.is_empty() || now.len() == all || now.ends_with(b":TRUNC"));
    }
});
