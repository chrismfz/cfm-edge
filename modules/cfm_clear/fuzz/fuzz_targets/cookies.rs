//! A site's `Set-Cookie` line (`cfm_clear::cookies`): no panic, and the challenge's names as
//! another way of asking finds them.
#![no_main]
use cfm_clear::cookies::{of_challenge, of_edge};
use libfuzzer_sys::fuzz_target;

/// The same question over text: Latin-1, so that a byte is a character.
fn names(line: &[u8]) -> bool {
    let line: String = line.iter().map(|&b| b as char).collect();
    let pair = line.split_once(';').map_or(&line[..], |(p, _)| p);
    let Some((name, _)) = pair.split_once('=') else { return false };
    let name = name.trim_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']).to_ascii_lowercase();
    match name.strip_prefix("cfm_clearance_p") {
        Some(port) => !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()),
        None => ["cfm_clearance", "cfm_ok", "cfm_chal"].contains(&&name[..]),
    }
}

fuzz_target!(|d: &[u8]| {
    assert_eq!(of_challenge(d).is_some(), names(d));
    // a name in front, so that most inputs get past it
    for head in [&b"cfm_clearance"[..], b"cfm_clearance_p", b"CFM_OK", b" cfm_chal"] {
        let line = [head, d].concat();
        assert_eq!(of_challenge(&line).is_some(), names(&line));
    }
    let (edge, line) = d.split_at(d.len() / 2);
    let is = !line.is_empty() && !line.contains(&b'\n') && [b"\n", edge, b"\n"].concat().windows(line.len() + 2).any(|w| w == [b"\n", line, b"\n"].concat());
    assert_eq!(of_edge(line, edge), is);
});
