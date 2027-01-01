//! The same connections through CFM's cfm_tlsfp.lua (frozen: tests/cfm_tlsfp.lua, as it was until 2027-01) and through this crate: one
//! byte apart fails, for the daemon reads the fields by their place. Needs luajit, with `CFM_FLOW_LUA=1` (`make test-rust` sets it; a
//! missing luajit then FAILS). `CFM_FLOW_N` connections (40000).
use cfm_flow::stamp::{Connection, stamp};
use std::io::Write;
use std::process::{Command, Stdio};

struct Gen(u64);

impl Gen {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn of(&mut self, all: &[&str]) -> String {
        all[self.below(all.len())].into()
    }
    fn number(&mut self, most: usize) -> String {
        (0..self.below(most + 1)).map(|_| (b'0' + self.below(10) as u8) as char).collect()
    }
    /// Now and then a byte changed, cut, put in, or the whole of another kind.
    fn spoil(&mut self, s: String) -> Vec<u8> {
        let mut b = s.into_bytes();
        if self.below(4) == 0 {
            let at = self.below(b.len() + 1);
            let c = b"|/;,~?x-: \r\n\0aZ9\xff"[self.below(17)];
            match self.below(3) {
                0 => b.truncate(at),
                1 => b.insert(at, c),
                _ if at < b.len() => b[at] = c,
                _ => (),
            }
        }
        b
    }
    fn connection(&mut self) -> [Vec<u8>; 6] {
        // 1 to 7 as cfm-edge makes them, often about as long as they may be
        let long = [0, 0, 0, 900, 1900, 2030][self.below(6)];
        let list = "0x1a1a:".repeat(1 + long / 7) + &"a".repeat(self.below(40));
        let tuple = format!("1|TLSv1.3|{list}|X25519|{}|HTTP/{}|{}", self.of(&["h2", "http/1.1", ""]), self.of(&["1.1", "2.0", "3.0"]), self.of(&[".", "r", ""]));
        let settings: Vec<String> = (0..self.below(6)).map(|_| format!("{}:{}", self.number(2), self.number(9))).collect();
        let prio = self.of(&["0", "3:0:0:201,5:0:0:101", "1:1:0:256~"]);
        let h2fp = format!("{}|{}|{prio}|{}|{}", settings.join(";"), self.number(9), self.of(&["m,a,s,p", "m,p,a,s", "m,?,s", ""]), self.of(&["1:0:256", "0", "-"]));
        let rest = if self.below(3) == 0 { "-/-/-".into() } else { format!("{}/{}/{}", self.number(10), self.number(10), self.number(11)) };
        let rtt = format!("{}/{rest}", self.number(11));
        let options = self.of(&["mstnw", "mnwnns", "-", "mx30w", "mx1234", "x", "", "mstnq", "m-"]);
        let (win, mss, scale) = (self.number(6), self.of(&["1460", "-", "", "123456", "1-"]), self.of(&["8", "-", "1234", ""]));
        let syn = format!("{options}/{win}/{mss}/{scale}/{}/{}", self.number(4), self.of(&["d", "e", "de", "-", "ed", ""]));
        let ja4 = "t13d1516h2_8daaf6152771_02713d6af862".to_string();
        [tuple, ja4.clone(), ja4, h2fp, rtt, syn].map(|s| if self.below(5) == 0 { Vec::new() } else { self.spoil(s) })
    }
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() { "-".into() } else { b.iter().map(|c| format!("{c:02x}")).collect() }
}

#[test]
fn as_the_lua() {
    if std::env::var_os("CFM_FLOW_LUA").is_none() {
        eprintln!("not run: CFM_FLOW_LUA is not set");
        return;
    }
    let n: usize = std::env::var("CFM_FLOW_N").map_or(40_000, |v| v.parse().unwrap());
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let all: Vec<[Vec<u8>; 6]> = (0..n).map(|_| g.connection()).collect();
    let text: String = all.iter().map(|c| c.iter().map(|f| hex(f)).collect::<Vec<_>>().join(" ") + "\n").collect();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests");
    let mut lua = Command::new("luajit").args([&format!("{dir}/stamp.lua"), dir]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("luajit");
    let mut stdin = lua.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()).unwrap());
    let out = lua.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(out.status.success());
    let out = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.lines().count(), n);
    let mut fields = [0; 13];
    for (c, lua) in all.iter().zip(out.lines()) {
        let [tuple, ja4, ja4n, h2fp, rtt, syn] = c.each_ref().map(|f| &f[..]);
        let ours = stamp(&Connection { tuple, ja4, ja4n, h2fp, rtt, syn });
        assert_eq!(hex(ours.as_deref().unwrap_or(b"")), lua, "{:?}", c.each_ref().map(|f| String::from_utf8_lossy(f)));
        fields[ours.map_or(0, |v| v.iter().filter(|c| **c == b'|').count() + 1).min(12)] += 1;
    }
    // every length was there, and none of them by chance alone
    for at in [0, 7, 9, 10, 11, 12] {
        assert!(fields[at] * 200 > n, "{fields:?}");
    }
}

/// The Lua's `#raw > 1024`.
#[test]
fn the_longest_h2fp() {
    for (n, there) in [(1024, true), (1025, false)] {
        let h2fp = format!("1:{}|2|3|4|5", "9".repeat(n - 10));
        assert_eq!(h2fp.len(), n);
        let v = stamp(&Connection { tuple: b"1|TLSv1.3|||||", h2fp: h2fp.as_bytes(), ..Default::default() }).unwrap();
        assert_eq!(v.len() > 1000, there, "{n}");
    }
}

/// CFM's own list of what each field may say, which its daemon's reader goes by too (`internal/tlsfp`; `make test-rust` compares the files).
#[test]
fn the_shared_fixtures() {
    let lines = |f: &str| -> Vec<Vec<String>> {
        let text = std::fs::read_to_string(format!("{}/tests/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(|l| l.split('\t').map(Into::into).collect()).collect()
    };
    let t = "1|TLSv1.3|||||";
    let say = |c: Connection| String::from_utf8(stamp(&Connection { tuple: t.as_bytes(), ..c }).unwrap()).unwrap();
    let want = |before: &str, v: &str| if v.is_empty() { t.to_string() } else { format!("{t}{before}{v}") };
    let (h2, rest) = (lines("h2fp_field.txt"), lines("tls_rtt_tcpfp_field.txt"));
    assert!(h2.len() >= 10 && rest.len() >= 20);
    for l in &h2 {
        assert_eq!(say(Connection { h2fp: l[0].as_bytes(), ..Default::default() }), want("|||", &l[1]), "{}", l[0]);
    }
    for l in &rest {
        match &l[0][..] {
            "rtt" => assert_eq!(say(Connection { rtt: l[1].as_bytes(), ..Default::default() }), want("||||", &l[2]), "{}", l[1]),
            _ => assert_eq!(say(Connection { syn: l[1].as_bytes(), ..Default::default() }), want("|||||", &l[2]), "{}", l[1]),
        }
    }
}
