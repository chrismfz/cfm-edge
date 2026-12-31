#![no_main]
// The file of excludes: any rows under a right checksum are read or refused without a panic, an entry
// that is there is one of its lines', and a question about anything is answered. What precedes the
// first 0 byte is asked about (a host, a path), the rest is the rows. What is plain says every letter of the path.
use cfm_waf::excludes::{Client, Excludes, Said, plain};
use cfm_waf::judge::{Mode, Site};
use cfm_waf::sha256;
use libfuzzer_sys::fuzz_target;

struct Who;
impl Client for Who {
    fn country(&mut self) -> Option<[u8; 2]> {
        Some(*b"GR")
    }
    fn network(&mut self) -> Option<u32> {
        Some(6799)
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = Excludes::open(data);
    let at = data.iter().position(|b| *b == 0).unwrap_or(0);
    let (asked, rows) = (&data[..at], data.get(at + 1..).unwrap_or_default());
    let sum = sha256::hex(&sha256::digest(&[b"3 5\n", rows].concat()));
    let Ok(mut x) = Excludes::open(&[format!("CFMEXCL1 3 5 {sum}\n").as_bytes(), rows].concat()) else { return };
    let begun = rows.split(|b| *b == b'\n').filter(|l| l.starts_with(b"e ")).count();
    assert_eq!(x.counts().iter().sum::<usize>(), begun);
    let cut = asked.iter().position(|b| *b == b'/').unwrap_or(asked.len());
    let (host, path) = asked.split_at(cut);
    if let Said::Runs { rules, .. } = x.ask(host, path, true, 1_800_000_000, &mut Who) {
        assert!(rules.windows(2).all(|w| w[0].0 < w[1].0));
        let l: Vec<u32> = rules.iter().map(|(id, m)| Site::entry(*id, *m)).collect();
        assert!(l.iter().zip(&rules).all(|(v, (id, m))| (v & 0xffff, v >> 16) == (*id, *m as u32)));
        assert!(rules.iter().all(|(id, m)| *id > 0 || *m == Mode::Logonly));
    }
    if let Some(at) = path.iter().position(|b| *b == b' ') {
        let (target, path) = (&path[..at], &path[at + 1..]);
        let slashes = |s: &[u8]| s.iter().filter(|c| **c == b'/').count();
        let sent = target.split(|c| *c == b'?').next().unwrap();
        if plain(target, path) {
            assert!(slashes(sent) == slashes(path) && path.len() <= sent.len());
            assert!(!path.windows(2).any(|w| w == b"//") && !path.windows(4).any(|w| w == b"/../"));
        }
        assert!(!plain(path, path) || !path.contains(&b'%') && !path.contains(&b'?'));
    }
    // (the case of a host does not count, and the same list written again changes nothing)
    let said = x.ask(host, b"/", true, 1_800_000_000, &mut Who);
    let sum = sha256::hex(&sha256::digest(&[b"3 6\n", rows].concat()));
    assert!(x.renew(&[format!("CFMEXCL1 3 6 {sum}\n").as_bytes(), rows].concat()));
    assert_eq!(said, x.ask(&host.to_ascii_uppercase(), b"/", true, 1_800_000_000, &mut Who));
});
