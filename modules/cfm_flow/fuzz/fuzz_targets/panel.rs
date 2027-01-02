//! What a stranger sends to cPanel's ports, and what the daemon says of it (`cfm_flow::panel`, `answer::words`): no panic, and
//!
//! - where the challenge leads back to is a path on the same port, in one line, and never the challenge itself;
//! - a line of the log is one line, and what is in a path makes no field of its own and pushes none out;
//! - a path is a session's only where the address as it was sent is one, too;
//! - the words of an answer are there wherever the answer can be read.
#![no_main]
use cfm_flow::answer;
use cfm_flow::panel::{Asks, Mode, Path, browser, challenge, login_reads, path, waf_line};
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
    let mut p = d.splitn(4, |&c| c == b'\n');
    let mut next = || p.next().unwrap_or_default();
    let (uri, sent, args, rest) = (next(), next(), next(), next());

    let to = challenge(sent, args);
    assert!(to.iter().all(u8::is_ascii_graphic));
    let back = decoded(to.strip_prefix(b"/__cfm_challenge?next=").unwrap());
    assert!(back.starts_with(b"/") && !back.starts_with(b"/__cfm_challenge?") && back != b"/__cfm_challenge" && back != b"/__cfm_verify", "{}", back.escape_ascii());

    if path(uri, sent, true) == Path::Session {
        assert!(sent.len() > 8 && uri.starts_with(b"/cpsess"));
    }
    assert!(path(uri, sent, false) != Path::Session);
    let _ = (login_reads(rest), login_reads(&[b"Basic ", rest].concat()), browser(rest));

    let a = Asks { scope: b"panel:2083", ip: b"192.0.2.1", host: b"a.example", uri: d, method: b"GET", agent: Some(rest) };
    let l = waf_line(Mode::Enforce, "block", b"WAF_X", Some(7), &a);
    assert!(!l.iter().any(|c| *c < b' ' || *c == 127));
    let f: Vec<&[u8]> = l.split(|&c| c == b' ').collect();
    assert_eq!((&f[2..5], &f[6..9]), (&[&b"scope=panel:2083"[..], b"ip=192.0.2.1", b"host=a.example"][..], &[&b"method=GET"[..], b"reason=WAF_X", b"rule_id=7"][..]));
    assert!(f[5].starts_with(b"uri=") && f[5].len() <= 4 + 512 + 3);

    assert_eq!(answer::words(d).is_some(), answer::read(d, b"", false).is_some());
});
