//! `tests/front.bin` (cfm-conf.sh's; `tests/front-tables.py` makes it) is a file the edge takes.
use cfm_tables::{address, keys, Answer, Mode, Tables, UaAction};

#[test]
fn the_file_of_the_first_steps() {
    let t = Tables::open(include_bytes!("../../../tests/front.bin").to_vec(), |b| Some(sha(b))).unwrap();
    let now = 1_800_000_000;
    let ip = |s: &str| address(s.as_bytes()).unwrap();
    assert_eq!(t.banned(ip("203.0.113.10"), now), Answer::Yes { mode: Mode::Enforce, wide: false });
    assert_eq!(t.locked_down(b"locked.example.com", now), Answer::Yes { mode: Mode::Enforce, wide: false });
    assert_eq!(t.ua_rule(&keys::user_agent(b"BadBot/1.0"), now), Some(Some(UaAction::Block)));
    assert_eq!(t.ua_rule(&keys::user_agent(b"slowbot"), now), Some(Some(UaAction::Throttle)));
    assert_eq!((t.alone(ip("10.9.9.9")), t.alone(ip("192.168.1.1"))), (Some(true), Some(false)));
    assert!(!t.any_policy());
}

/// `tests/panel.bin` is the same, with a deny.
#[test]
fn the_file_of_the_panel_ports() {
    let b = include_bytes!("../../../tests/panel.bin");
    let t = Tables::open(b.to_vec(), |_| b[40..72].try_into().ok()).unwrap();
    let ip = |s: &str| address(s.as_bytes()).unwrap();
    assert_eq!(t.denied(ip("203.0.113.65"), None, None, 1_800_000_000), Answer::Yes { mode: Mode::Enforce, wide: false });
    assert_eq!((t.denied(ip("203.0.113.66"), None, None, 1_800_000_000), t.alone(ip("10.9.9.9"))), (Answer::No, Some(true)));
}

/// The file's own, which this test does not check: it is another crate's to say what SHA-256 is.
fn sha(_: &[u8]) -> [u8; 32] {
    include_bytes!("../../../tests/front.bin")[40..72].try_into().unwrap()
}
