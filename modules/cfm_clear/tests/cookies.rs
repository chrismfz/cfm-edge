//! The `Set-Cookie` lines both repositories have (tests/setcookies.txt: cfm's Lua reads the
//! same file).
use cfm_clear::cookies::{of_challenge, of_edge};

#[test]
fn the_shared_lines() {
    let mut n = 0;
    for l in include_str!("setcookies.txt").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<String> = l.split('\t').map(|s| s.replace("\\t", "\t").replace("\\n", "\n")).collect();
        let [want, edge, line] = &f[..] else { panic!("three fields: {l}") };
        let edge = if edge == "-" { "" } else { edge };
        let gone = of_challenge(line.as_bytes()).is_some() && !of_edge(line.as_bytes(), edge.as_bytes());
        assert_eq!(gone, want == "remove", "{l}");
        n += 1;
    }
    assert!(n >= 40, "{n} lines");
}

#[test]
fn the_name_as_written_and_no_empty_line_of_the_edge() {
    assert_eq!(of_challenge(b" Cfm_OK =1; Path=/"), Some(&b"Cfm_OK"[..]));
    for l in [&b""[..], b"=", b";", b" ", b" = ", b"\xff=\xff"] {
        assert_eq!(of_challenge(l), None, "{l:?}");
        assert!(!of_edge(l, b"\n\n") || !l.is_empty());
    }
    assert!(!of_edge(b"", b""));
}
