//! What a request says of its body, and what the daemon says of an upload (`cfm_flow::body`): no panic, and
//!
//! - whether a body is read does not hang on how a path or a type is written, in large letters or small;
//! - one that is read where nothing holds it back is read where something does;
//! - the address of a kept form is one line, and says the form's own when it is read back;
//! - only an answer that says `block` refuses an upload.
#![no_main]
use cfm_flow::answer;
use cfm_flow::body::{Asked, Budgets, challenge, infected, read};
use libfuzzer_sys::fuzz_target;

fn decoded(s: &[u8]) -> Vec<u8> {
    let (mut o, mut i) = (Vec::new(), 0);
    while i < s.len() {
        if s[i] == b'%' {
            o.push(u8::from_str_radix(core::str::from_utf8(&s[i + 1..i + 3]).unwrap(), 16).unwrap());
            i += 2;
        } else {
            o.push(s[i]);
        }
        i += 1;
    }
    o
}

fuzz_target!(|d: &[u8]| {
    let mut p = d.splitn(5, |&c| c == b'\n');
    let mut next = || p.next().unwrap_or_default();
    let (method, path, args, ctype, rest) = (next(), next(), next(), next(), next());
    let length = rest.first().map(|&n| 1u64 << (n % 40));
    for method in [method, b"POST", b"PUT", b"GET"] {
        let a = Asked { method, path, args, ctype, length, buffered: false };
        let is = read(&a);
        let (path, ctype) = (path.to_ascii_uppercase(), ctype.to_ascii_uppercase());
        assert_eq!(read(&Asked { path: &path, ctype: &ctype, ..a }), is);
        assert!(!is || read(&Asked { buffered: true, ..a }));
    }
    let b = Budgets { other: 1, form: 2, json: 3, xml: 4, multipart: 5 };
    assert!((1..=5).contains(&b.of(ctype)));

    let to = challenge(path, "n0123");
    assert!(to.iter().all(u8::is_ascii_graphic));
    let sep: &[u8] = if path.contains(&b'?') { b"&" } else { b"?" };
    assert_eq!(decoded(to.strip_prefix(b"/__cfm_challenge?next=").unwrap()), [path, sep, b"cfm_rt=n0123"].concat());

    for said in [d, rest] {
        if infected(said).is_some() {
            assert!(said.windows(4).any(|w| w == b"true"));
        }
        let _ = (answer::read(said, b"a.example", false), answer::may_keep(said), answer::fields_differ(said, d));
    }
});
