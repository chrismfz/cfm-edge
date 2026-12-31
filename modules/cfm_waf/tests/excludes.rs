//! The excludes against the daemon's own answers. `tests/excludes/` is CFM's `scripts/tests/fixtures/waf_exclude*`
//! (`make test-rust` compares them); `CFM_EXCLUDES=<dir>` has more of the same kind, from CFM's
//! `CFM_EXCLUDES_OUT=<dir> go test ./internal/webdetector -run TestEdgeExcludesFixture`.

use cfm_waf::excludes::{Client, Excludes, Said, lower, plain};
use cfm_waf::judge::Mode;
use cfm_waf::sha256;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/excludes/");

fn read(name: &str) -> Vec<u8> {
    std::fs::read(name).unwrap_or_else(|e| panic!("{name}: {e}"))
}

struct Who(Option<[u8; 2]>, Option<u32>, usize);

impl Client for Who {
    fn country(&mut self) -> Option<[u8; 2]> {
        self.2 += 1;
        self.0
    }
    fn network(&mut self) -> Option<u32> {
        self.2 += 1;
        self.1
    }
}

fn nobody() -> Who {
    Who(None, None, 0)
}

fn unescape(s: &[u8]) -> Vec<u8> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < s.len() {
        if s[i] == b'%' {
            out.push(u8::from_str_radix(core::str::from_utf8(&s[i + 1..i + 3]).unwrap(), 16).unwrap());
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn file(rows: &str) -> Vec<u8> {
    let sum = sha256::hex(&sha256::digest(format!("3 5\n{rows}").as_bytes()));
    format!("CFMEXCL1 3 5 {sum}\n{rows}").into_bytes()
}

fn of(rows: &str) -> Excludes {
    Excludes::open(&file(rows)).unwrap()
}

fn escape(s: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._~/-*?".contains(&b);
    s.bytes().map(|b| if plain(b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn runs(rules: &[u32]) -> Said {
    Said::Runs { critical: false, rules: rules.iter().map(|id| (*id, Mode::Disabled)).collect() }
}

/// The daemon's file and its answers. Returns how many.
fn as_the_daemon(policy: &str, asks: &str) -> usize {
    let x = Excludes::open(&read(policy)).unwrap_or_else(|e| panic!("{policy}: {e}"));
    assert_eq!(x.counts()[4], 0, "{policy}: entries left out");
    let asks = read(asks);
    let mut n = 0;
    for line in asks.split(|c| *c == b'\n').filter(|l| !l.is_empty()) {
        let f: Vec<&[u8]> = line.split(|c| *c == b'\t').collect();
        let cc = <[u8; 2]>::try_from(f[2]).ok();
        let asn = core::str::from_utf8(f[3]).unwrap().parse().ok();
        let said = match x.ask(&unescape(f[0]), &unescape(f[1]), true, 1_798_000_000, &mut Who(cc, asn, 0)) {
            Said::All => "all".to_string(),
            Said::Runs { critical, rules } => {
                let l: Vec<String> = rules.iter().map(|(id, m)| if *m == Mode::Disabled { id.to_string() } else { format!("{id}={}", m.name()) }).collect();
                l.join(",") + if critical { "+critical" } else { "" }
            }
        };
        assert_eq!(said.as_bytes(), f[4], "{policy}: {}", String::from_utf8_lossy(line));
        n += 1;
    }
    n
}

#[test]
fn what_the_daemon_says() {
    assert!(as_the_daemon(&format!("{DIR}waf_excludes.policy"), &format!("{DIR}waf_excludes.asks")) >= 700);
    if let Ok(dir) = std::env::var("CFM_EXCLUDES") {
        let (mut files, mut n) = (0, 0);
        for i in 0.. {
            let p = format!("{dir}/{i}.policy");
            if !std::path::Path::new(&p).exists() {
                break;
            }
            n += as_the_daemon(&p, &format!("{dir}/{i}.asks"));
            files += 1;
        }
        println!("{files} lists, {n} questions");
        assert!(files > 0);
    }
}

#[test]
fn values() {
    let mut n = 0;
    for line in String::from_utf8(read(&format!("{DIR}waf_exclude_value.txt"))).unwrap().lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let x = of(&format!("e {} all 0 0 0 0 0 {}\nend 1\n", f[0], escape(f[1])));
        let asked = unescape(f[2].as_bytes());
        let said = if f[0] == "host" { x.ask(&asked, b"/", true, 0, &mut nobody()) } else { x.ask(b"h.example", &asked, true, 0, &mut nobody()) };
        assert_eq!(said == Said::All, f[3] == "1", "{line}");
        n += 1;
    }
    assert!(n >= 70);
}

#[test]
fn scopes_and_clients() {
    let mut n = 0;
    for line in String::from_utf8(read(&format!("{DIR}waf_exclude_scope.txt"))).unwrap().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() || line.starts_with('#') {
            continue;
        }
        let scope: Vec<&str> = if f[0] == "-" { vec![] } else { f[0].split(',').collect() };
        let lines: String = scope.iter().map(|h| format!("s {}\n", escape(h))).collect();
        let x = of(&format!("e path all 0 0 {} 0 0 /import/\n{lines}end 1\n", scope.len()));
        assert_eq!(x.ask(f[1].as_bytes(), b"/import/x", true, 0, &mut nobody()) == Said::All, f[2] == "1", "{line}");
        n += 1;
    }
    assert!(n >= 40);
    n = 0;
    for line in String::from_utf8(read(&format!("{DIR}waf_exclude_client.txt"))).unwrap().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() || line.starts_with('#') {
            continue;
        }
        let list = |s: &str| -> Vec<String> { if s == "-" { vec![] } else { s.split(',').map(String::from).collect() } };
        let (cc, asn) = (list(f[0]), list(f[1]));
        let lines: String = cc.iter().map(|c| format!("c {c}\n")).chain(asn.iter().map(|a| format!("n {a}\n"))).collect();
        let x = of(&format!("e path rules 0 1 0 {} {} /\nr 402\n{lines}end 1\n", cc.len(), asn.len()));
        // (an ASN of 0 is no record: not known)
        let mut who = Who(f[2].as_bytes().try_into().ok(), f[3].parse().ok(), 0);
        assert_eq!(x.ask(b"a.gr", b"/x", true, 0, &mut who) == runs(&[402]), f[4] == "1", "{line}");
        n += 1;
    }
    assert!(n >= 18);
}

/// An entry this build cannot read whole is left out, and the others stay.
#[test]
fn in_doubt_the_rule_runs() {
    let good = "e path rules 0 1 0 0 0 /good\nr 404\n";
    for bad in [
        "e path rules 0 1 0 0 0 /x\nr 402\nz 1\n",        // a letter of a newer daemon
        "e path rules 0 0 0 0 0 /x\n",                    // rules, and none named
        "e path rules 0 2 0 0 0 /x\nr 402\n",             // one line lost
        "e path all 0 0 1 0 0 /x\n",                      // its scope lost: not one for every host
        "e path all 0 0 0 0 0 /x\ns a.gr\n",              // or not announced
        "e path all 0 0 0 1 0 /x\nc GR\n",                // the whole WAF for some clients
        "e path critical 0 0 0 0 1 /x\nn 6799\n",
        "e path rules 0 1 0 1 0 /x\nr 402\nc gr\n",
        "e path rules 0 1 0 0 1 /x\nr 402\nn 0\n",
        "e path rules 0 1 0 0 0 /x\nr x\n",
        "e path all 0 1 0 0 0 /x\nr 402\n",
        "e path most 0 0 0 0 0 /x\n",
        "e path disabled 0 1 0 0 0 /x\nr 402\n",
        "e path block 0 0 0 0 0 /x\n",                    // every rule a block
        "e path challenge_v2 0 0 0 0 0 /x\n",
        "e path logonly 0 0 0 1 0 /x\nc GR\n",            // all of them, for some clients
        "e path logonly 0 1 0 0 0 /x\n",
        "e path rules 0 1 0 0 0 /x\nr 0\n",
        "e path logonly 0 1 0 0 0 /x\nr 65536\n",
        "e port all 0 0 0 0 0 443\n",
        "e path all 0 0 0 0 0 x\n",
        "e path all 0 0 0 0 0 /x%2\n",
        "e path all 0 0 0 0 0 /x[1]\n",
        "e path all -1 0 0 0 0 /x\n",
        "e path all 0 0 0 0 0 0 /x\n",
        "e path all 0 0 0 0 0 \n",
    ] {
        for rows in [format!("{bad}{good}end 2\n"), format!("{good}{bad}end 2\n")] {
            let x = of(&rows);
            assert_eq!(x.counts(), [0, 0, 1, 0, 1], "{rows}");
            assert_eq!(x.ask(b"a.gr", b"/x", true, 0, &mut Who(Some(*b"GR"), Some(6799), 0)), runs(&[]), "{rows}");
            assert_eq!(x.ask(b"a.gr", b"/good", true, 0, &mut nobody()), runs(&[404]), "{rows}");
        }
    }
    // one host of a scope that cannot be read: the others stay; none left: no host
    let x = of("e path all 0 0 2 0 0 /x\ns %zz\ns a.gr\ne path all 0 0 1 0 0 /y\ns %zz\nend 2\n");
    assert_eq!((x.ask(b"a.gr", b"/x", true, 0, &mut nobody()), x.ask(b"b.gr", b"/x", true, 0, &mut nobody())), (Said::All, runs(&[])));
    assert_eq!(x.ask(b"a.gr", b"/y", true, 0, &mut nobody()), runs(&[]));
}

#[test]
fn a_file_that_is_not_whole() {
    let rows = "e path all 0 0 0 0 0 /x\nend 1\n";
    let whole = file(rows);
    assert!(Excludes::open(&whole).is_ok());
    for i in 0..whole.len() {
        assert!(Excludes::open(&whole[..i]).is_err(), "cut at {i}");
        let mut b = whole.clone();
        b[i] ^= 1;
        assert!(Excludes::open(&b).is_err(), "changed at {i}");
    }
    for bad in ["", "end 1\n", "e path all 0 0 0 0 0 /x\n", "end 0\nend 0\n", "r 402\nend 0\n", "e path all 0 0 0 0 0 /x\nhello\nend 1\n", "end 0"] {
        assert!(Excludes::open(&file(bad)).is_err(), "{bad:?}");
    }
    let none = of("end 0\n");
    assert_eq!((none.seq(), none.written(), none.counts()), (3, 5, [0; 5]));
    assert_eq!(none.ask(b"a.gr", b"/", true, 0, &mut nobody()), runs(&[]));
}

#[test]
fn until_and_who() {
    let x = of("e host rules 100 1 0 0 0 a.gr\nr 402\ne path rules 0 1 0 1 1 /api/\nr 201\nc GR\nn 6799\nend 2\n");
    assert_eq!(x.ask(b"a.gr", b"/", true, 99, &mut nobody()), runs(&[402]));
    assert_eq!(x.ask(b"a.gr", b"/", true, 100, &mut nobody()), runs(&[]));
    // nobody is looked up for a request that no such entry is about
    let mut who = Who(Some(*b"GR"), Some(6799), 0);
    assert_eq!((x.ask(b"b.gr", b"/x", true, 0, &mut who), who.2), (runs(&[]), 0));
    assert_eq!((x.ask(b"b.gr", b"/api/x", true, 0, &mut who), who.2), (runs(&[201]), 2));
    // the whole WAF before the rest, and critical next to rules
    let x = of("e host rules 0 2 0 0 0 a.gr\nr 402\nr 201\ne host critical 0 0 0 0 0 a.gr\ne path all 0 0 0 0 0 /off\ne path rules 0 1 0 0 0 /\nr 402\nend 4\n");
    assert_eq!(x.ask(b"www.a.gr", b"/", true, 0, &mut nobody()), Said::Runs { critical: true, rules: vec![(201, Mode::Disabled), (402, Mode::Disabled)] });
    assert_eq!(x.ask(b"a.gr", b"/off", true, 0, &mut nobody()), Said::All);
    assert_eq!((x.ask(b"", b"/off", true, 0, &mut nobody()), x.ask(b"a.gr", b"", true, 0, &mut nobody())), (runs(&[]), runs(&[])));
}

/// A rule that does another thing for a site: what counts where two entries take one request.
#[test]
fn another_mode() {
    let x = of(concat!(
        "e host block 0 2 0 0 0 a.gr\nr 402\nr 333\n",
        "e path logonly 0 1 1 0 0 /import/\nr 333\ns a.gr\n",
        "e host challenge_v2 0 1 0 0 0 a.gr\nr 333\n",
        "e path challenge_click 0 1 1 0 0 /import/\nr 701\ns a.gr\n",
        "e host rules 0 1 0 0 0 a.gr\nr 701\n",
        "e path logonly 0 0 1 0 0 /quiet\ns a.gr\n",
        "e path block 0 1 1 0 0 /quiet/not\nr 402\ns a.gr\n",
        "e host logonly 0 0 0 0 0 b.gr\n",
        "e host rules 0 1 0 0 0 b.gr\nr 501\n",
        "e host critical 0 0 0 0 0 b.gr\n",
        "e host logonly 0 1 0 1 0 c.gr\nr 402\nc GR\n",
        "end 11\n"
    ));
    assert_eq!(x.counts(), [0, 1, 2, 8, 0]);
    let ask = |host: &str, path: &str| match x.ask(host.as_bytes(), path.as_bytes(), true, 0, &mut Who(Some(*b"GR"), None, 0)) {
        Said::All => panic!("{host} {path}"),
        Said::Runs { critical, rules } => (critical, rules.iter().map(|(id, m)| format!("{id}={}", m.name())).collect::<Vec<_>>().join(" ")),
    };
    let no = |s: &str| (false, s.to_string());
    // two on the host: the one that does less
    assert_eq!(ask("www.a.gr", "/"), no("333=challenge_v2 402=block 701=disabled"));
    // the one on the path before both, also where it does more
    assert_eq!(ask("a.gr", "/import/x"), no("333=logonly 402=block 701=challenge_click"));
    // all of them on a path: before what the host has, but not before the path's own
    assert_eq!(ask("a.gr", "/quiet"), no("0=logonly"));
    assert_eq!(ask("a.gr", "/quiet/not"), no("0=logonly 402=block"));
    // all of them on a host: a rule that is named keeps what it is named with
    assert_eq!(ask("b.gr", "/"), (true, "0=logonly 501=disabled".into()));
    assert_eq!(ask("c.gr", "/"), no("402=logonly"));
    let path = x.ask(b"a.gr", b"/import/x", false, 0, &mut nobody());
    assert_eq!(path, x.ask(b"a.gr", b"/", true, 0, &mut nobody()), "a path that was not sent as it is");
}

#[test]
fn letters() {
    for (a, b) in [("ΚΑΤΑΛΟΓΟΣ", "καταλογοσ"), ("İx", "ix"), ("É\u{212a}", "ék"), ("ẞ", "ß"), ("abC", "abc")] {
        assert_eq!(lower(a.as_bytes()), b.as_bytes(), "{a}");
    }
    assert_eq!(lower(b"\xe9A\xce\xc3\x89"), b"\xe9a\xce\xc3\xa9");
}

/// A list as long as the daemon writes one costs a request about what a short one does, and a hostile
/// pattern no more than the product of the two lengths.
#[test]
fn many_and_long() {
    let rows: String = (0..2000).map(|i| match i % 3 {
        0 => format!("e host critical 0 0 1 0 0 s{i}.gr\ns s{i}.gr\n"),
        _ => format!("e path rules 0 1 1 0 0 /folder{i}/x\nr 402\ns s{i}.gr\n"),
    }).collect();
    let x = of(&format!("{rows}end 2000\n"));
    // and as the owners of the sites write them, all on the same path
    let same: String = (0..2000).map(|i| format!("e path rules 0 1 2 0 0 /wp-admin/admin-ajax.php\nr 402\ns s{i}.gr\ns www.s{i}.gr\n")).collect();
    let y = of(&format!("{same}end 2000\n"));
    for (what, x, path) in [("each its own folder", &x, &b"/product/some-thing/x"[..]), ("the same path", &y, b"/wp-admin/admin-ajax.php")] {
        let t = std::time::Instant::now();
        for _ in 0..20_000 {
            assert_eq!(x.ask(b"www.some-shop.gr", path, true, 0, &mut nobody()), runs(&[]));
        }
        let each = t.elapsed().as_nanos() / 20_000;
        println!("2,000 entries, {what}, none matches: {each} ns a request");
        assert!(each < 20_000, "{each} ns");
    }
    assert_eq!(y.ask(b"WWW.s7.gr", b"/wp-admin/admin-ajax.php", true, 0, &mut nobody()), runs(&[402]));
    assert_eq!(y.ask(b"x.s7.gr", b"/wp-admin/admin-ajax.php", true, 0, &mut nobody()), runs(&[]));
    let x = of(&format!("e path all 0 0 0 0 0 /{}b\nend 1\n", "a*".repeat(500)));
    let t = std::time::Instant::now();
    let long = [b"/".to_vec(), b"a".repeat(8000)].concat();
    assert_eq!(x.ask(b"a.gr", &long, true, 0, &mut nobody()), runs(&[]));
    println!("a hostile pattern: {:?}", t.elapsed());
    assert!(t.elapsed().as_secs() < 2);
}

/// The daemon writes the same list again every minute: only its time is new. Anything else is a file to open.
#[test]
fn renewed() {
    let of = |seq: u64, written: i64, rows: &str| {
        let sum = sha256::hex(&sha256::digest(format!("{seq} {written}\n{rows}").as_bytes()));
        format!("CFMEXCL1 {seq} {written} {sum}\n{rows}").into_bytes()
    };
    let rows = "e host all 0 0 0 0 0 a.gr\nend 1\n";
    let mut x = Excludes::open(&of(3, 5, rows)).unwrap();
    assert!(x.renew(&of(3, 65, rows)));
    assert_eq!((x.seq(), x.written()), (3, 65));
    let cut = &of(3, 125, rows)[..60];
    let mut damaged = of(3, 125, rows);
    *damaged.last_mut().unwrap() = b' ';
    let other = "e host all 0 0 0 0 0 b.gr\nend 1\n";
    for file in [of(4, 125, rows), of(3, 125, other), of(3, 125, "end 0\n"), damaged, cut.to_vec(), Vec::new()] {
        assert!(!x.renew(&file), "{}", String::from_utf8_lossy(&file));
    }
    assert_eq!((x.seq(), x.written()), (3, 65));
    assert_eq!(x.ask(b"a.gr", b"/", true, 0, &mut nobody()), Said::All);

    // a long list, in the time that a worker has for it
    let long: String = (0..2000).map(|i| format!("e path rules 0 1 1 0 0 /p{i}\nr 402\ns {}s{i}.gr\n", "a".repeat(400))).collect::<String>() + "end 2000\n";
    let (a, b) = (of(1, 5, &long), of(1, 65, &long));
    let t = std::time::Instant::now();
    let mut x = Excludes::open(&a).unwrap();
    let opened = t.elapsed();
    let t = std::time::Instant::now();
    assert!(x.renew(&b));
    println!("{} bytes: opened in {opened:?}, renewed in {:?}", a.len(), t.elapsed());
}

/// An entry on a path is for a path that the site gets as it is asked about; one on a host is for the host.
#[test]
fn a_path_as_it_was_sent() {
    for (target, path, is) in [
        ("/api/x", "/api/x", true),
        ("/api/x?a=/../%2f", "/api/x", true),
        ("/api/%78%C3%a9", "/api/x\u{e9}", true),
        ("/a%20b", "/a b", true),
        ("/a+b", "/a+b", true),
        ("/a%2541", "/a%41", true),
        ("/api/", "/api/", true),
        ("//api/x", "/api/x", false),
        ("/api/./x", "/api/x", false),
        ("/api%2Fx", "/api/x", false),
        ("/api/x/", "/api/x", false),
        ("/api", "/api/x", false),
        ("/api/%7", "/api/%7", false),
        ("/api/%zz", "/api/%zz", false),
        ("/API/x", "/api/x", false),
        ("", "/", false),
        ("?a", "/", false),
        ("*", "*", true),
        ("/", "/", true),
        ("/a/...", "/a/...", true),
        ("/a/.b/", "/a/.b/", true),
        ("/a/../b", "/a/../b", false),
        ("/a/./b", "/a/./b", false),
        ("/a/..", "/a/..", false),
        ("/a//b", "/a//b", false),
        ("//", "//", false),
    ] {
        assert_eq!(plain(target.as_bytes(), path.as_bytes()), is, "{target} {path}");
    }
    let x = of("e path all 0 0 0 0 0 /api\ne path rules 0 1 0 0 0 /api/x\nr 402\ne host rules 0 1 0 0 0 a.gr\nr 201\ne path all 0 0 0 0 0 /v?/*\nend 4\n");
    assert_eq!((x.ask(b"b.gr", b"/api/x", true, 0, &mut nobody()), x.ask(b"b.gr", b"/v1/x", true, 0, &mut nobody())), (Said::All, Said::All));
    for path in [&b"/api/x"[..], b"/api", b"/v1/x"] {
        assert_eq!(x.ask(b"b.gr", path, false, 0, &mut nobody()), runs(&[]));
        assert_eq!(x.ask(b"a.gr", path, false, 0, &mut nobody()), runs(&[201]));
    }
}
