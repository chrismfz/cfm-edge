//! The `tls_fp` tuple. The same handshakes through CFM's cfm_tlsfp.lua
//! (frozen: tests/cfm_tlsfp.lua) and through this crate: one byte apart fails,
//! because the id made of the tuple names a client in cfm-web and in every
//! armed policy. A change meant to be one changes both. Needs luajit, with
//! `CFM_FP_LUA=1` (`make test-rust` sets it). `CFM_FP_N` handshakes (20000).
mod common;
use cfm_fp::tls::{Tls, MAX_FIELD, MAX_TUPLE};
use std::io::Write;
use std::process::{Command, Stdio};

fn tuple(f: [&str; 6]) -> Option<String> {
    let b = f.map(str::as_bytes);
    let t = Tls::new(b[0], b[1], b[2], b[3], b[5])?.tuple(b[4])?;
    Some(String::from_utf8(t).unwrap())
}

#[test]
fn a_browser() {
    let v = tuple(["TLSv1.3", "0x1a1a:TLS_AES_128_GCM_SHA256", "0x2a2a:X25519:prime256v1", "h2", "HTTP/2.0", "."]);
    assert_eq!(v.unwrap(), "1|TLSv1.3|0x1a1a:TLS_AES_128_GCM_SHA256|0x2a2a:X25519:prime256v1|h2|HTTP/2.0|.");
}

#[test]
fn nothing_set() {
    assert_eq!(tuple(["", "A", "B", "h2", "HTTP/2.0", "."]), None);
    assert_eq!(tuple(["-", "A", "B", "h2", "HTTP/2.0", "."]), None);
    assert_eq!(tuple(["TLSv1.2", "", "", "", "", ""]).unwrap(), "1|TLSv1.2|||||");
}

#[test]
fn no_separator_and_no_line_end_from_a_client() {
    let v = tuple(["TLSv1.3", "A|B\r\nC", "x\0y", "h2|", "HTTP/1.1 \r", "r"]).unwrap();
    assert_eq!(v, "1|TLSv1.3|ABC|xy|h2|HTTP/1.1|r");
}

#[test]
fn long_lists_give_way_and_say_so() {
    let many = "0x1234:".repeat(600);
    let v = tuple(["TLSv1.3", &many, &many, "h2", "HTTP/2.0", "."]).unwrap();
    let f: Vec<&str> = v.split('|').collect();
    assert_eq!((f.len(), f[4], f[5], f[6]), (7, "h2", "HTTP/2.0", "."));
    assert!(f[2].ends_with(":0x1234:TRUNC") && f[3].ends_with(":0x1234:TRUNC"));
    assert!(v.len() <= MAX_TUPLE && f[2].len() <= MAX_FIELD);
}

struct Gen(u64);

impl Gen {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn any(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1)).map(|_| self.below(256) as u8).collect()
    }
    /// A `:` list as nginx renders one, often about as long as a bound.
    fn list(&mut self) -> Vec<u8> {
        const NAMES: [&str; 7] =
            ["0x1a1a", "TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES256-SHA384", "X25519", "prime256v1", "", "0x0a0a0ad"];
        let about = [0, 60, 500, 1005, 1016, 1024, 1030, 2100][self.below(8)] + self.below(24);
        let mut out: Vec<u8> = Vec::new();
        let long = self.below(12) == 0; // one name without a ":"
        while out.len() < about {
            if !out.is_empty() && !long {
                out.push(b':');
            }
            out.extend(NAMES[self.below(7)].bytes().chain(long.then_some(b'x')));
        }
        // to the byte, in half of them
        if self.below(2) == 0 {
            out.truncate(about);
        }
        if self.below(10) == 0 {
            let at = self.below(out.len() + 1);
            out.splice(at..at, self.any(5));
        }
        out
    }
}

/// protocol, ciphers, curves, ALPN, HTTP version, resumed; empty: not set
type Case = [Vec<u8>; 6];

#[test]
fn the_same_as_cfms_lua() {
    if std::env::var("CFM_FP_LUA").is_err() {
        eprintln!("not run: CFM_FP_LUA is unset (make test-rust sets it)");
        return;
    }
    let n = std::env::var("CFM_FP_N").map_or(20_000, |n| n.parse().unwrap());
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let mut cases: Vec<Case> = (0..n)
        .map(|_| {
            let odd = g.below(12) == 0;
            let mut pick = |from: &[&str]| from[g.below(from.len())].as_bytes().to_vec();
            let (p, a, h, r) = (
                pick(&["TLSv1.3", "TLSv1.2", "TLSv1.3", "", "-", "unknown"]),
                pick(&["h2", "http/1.1", "h3", "", "-"]),
                pick(&["HTTP/2.0", "HTTP/1.1", "HTTP/1.0", "HTTP/3.0", "HTTP/1.10", "", "HTTP/1.1 "]),
                pick(&[".", "r", ""]),
            );
            let mut c = [p, g.list(), g.list(), a, h, r];
            if odd {
                let at = g.below(6);
                let most = [4, 40, 1100, 3000][g.below(4)];
                c[at] = g.any(most);
            }
            c
        })
        .collect();
    // every length of the two lists around the whole's bound and each field's
    for a in (980..1035).chain([0, 1, 5, 6, 7, 8]) {
        for b in 980..1035 {
            let list = |n: usize| b"ab:cde:".iter().copied().cycle().take(n).collect::<Vec<u8>>();
            cases.push([b"TLSv1.3".to_vec(), list(a), list(b), b"h2".to_vec(), b"HTTP/2.0".to_vec(), b".".to_vec()]);
        }
    }
    // the fields around them so long that little or nothing is left for the lists
    for x in (0..1100).step_by(7) {
        let (l, y) = (vec![b'z'; 1024], vec![b'y'; x]);
        cases.push([l.clone(), l.clone(), b"a:b".to_vec(), y.clone(), b"HTTP/2.0".to_vec(), b".".to_vec()]);
        cases.push([l.clone(), b"a:b".to_vec(), l.clone(), y, l.clone(), b".".to_vec()]);
    }

    let hex = |b: &[u8]| -> String {
        if b.is_empty() { "-".into() } else { b.iter().map(|b| format!("{b:02x}")).collect() }
    };
    let asked: String = cases.iter().map(|c| c.iter().map(|f| hex(f)).collect::<Vec<_>>().join(" ") + "\n").collect();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let mut lua = Command::new("luajit")
        .args([&format!("{dir}/tuple.lua"), dir])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("luajit");
    let mut to = lua.stdin.take().unwrap();
    let writer = std::thread::spawn(move || to.write_all(asked.as_bytes()));
    let out = lua.wait_with_output().unwrap();
    assert!(out.status.success(), "luajit failed");
    writer.join().unwrap().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.lines().count(), cases.len());

    let (mut some, mut cut, mut none) = (0, 0, 0);
    for (c, lua) in cases.iter().zip(out.lines()) {
        let ours = Tls::new(&c[0], &c[1], &c[2], &c[3], &c[5]).and_then(|t| t.tuple(&c[4]));
        match &ours {
            None => none += 1,
            Some(t) if t.windows(6).any(|w| w == b":TRUNC") => cut += 1,
            Some(_) => some += 1,
        }
        assert_eq!(ours.map_or("-".into(), |t| hex(&t)), lua, "{c:?}");
    }
    println!("{} handshakes: {some} whole, {cut} cut, {none} without a tuple", cases.len());
    // a test that compared little is not a pass
    assert!(some > n / 10 && cut > n / 10 && none > n / 20);
}
