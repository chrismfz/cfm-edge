//! `told.rs` makes of every line of `told.tsv` what CFM's own Lua made of it (`scripts/tests/cfm_waf_told_test.lua` there says what a line is).

use cfm_waf::judge::{Cleared, Mode, Recorded, Verdict};
use cfm_waf::told::{without_cart, Told, Who};

const FILE: &str = include_str!("told.tsv");

fn hit(s: &str) -> Recorded {
    let mut f = s.splitn(4, ':');
    let mut next = || f.next().unwrap();
    let (id, action, was, reason) = (next(), next(), next(), next());
    let was = match was {
        "-" => None,
        "none" => Some(Mode::Disabled),
        w => Some(Mode::of(w).unwrap()),
    };
    Recorded { id: id.parse().unwrap(), action: Mode::of(action).unwrap(), ttl: 1, reason: reason.into(), was }
}

#[test]
fn as_the_lua() {
    let (mut hits, mut ways) = (0, 0);
    for line in FILE.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f[0] == "go" {
            assert_eq!(String::from_utf8(without_cart(f[1].as_bytes())).unwrap(), f[3], "{line}");
            ways += 1;
            continue;
        }
        let (ip, action, id, turned) = (f[1], Mode::of(f[2]).unwrap(), f[3].parse::<u32>().unwrap(), f[4] == "1");
        let all: Vec<Recorded> = f[5].split(',').map(hit).collect();
        let head = all.iter().position(|h| h.id == id).unwrap();
        let v = Verdict { hits: all, head: Some(head), evidence: Vec::new() };
        let t = Told::of(&v, Some(&Cleared { head, action, converted: turned }), true).unwrap();
        // what stands in the push, by its members
        let push = String::from_utf8(t.push(&Who::default())).unwrap();
        let list = |name: &str| {
            let Some(at) = push.find(&format!("\"{name}\":[")) else { return String::new() };
            let rest = &push[at + name.len() + 4..];
            rest[..rest.find(']').unwrap()].replace([' ', '"'], "").replace(',', " ")
        };
        let burst = t.burst().map_or(String::new(), |b| format!("501 {}", String::from_utf8_lossy(&b.by.reason)));
        // (the window of cfm_waf.lua's own default)
        let got = [
            String::from_utf8(t.key(ip.as_bytes())).unwrap(), t.window(60).to_string(), list("also_rule_ids"), list("site_modes"), burst,
            u8::from(t.crawl()).to_string(), u8::from(t.own()).to_string(),
        ];
        assert_eq!(got.as_slice(), &f[7..], "{line}");
        hits += 1;
    }
    assert!(hits > 400 && ways > 150, "{hits} {ways}");
}

#[test]
fn what_it_is_told() {
    let of = |id, action, reason: &str| Recorded { id, action, ttl: 600, reason: reason.into(), was: None };
    let headers: [(&[u8], &[u8]); 7] = [
        (b"user-agent", b""), (b"User-Agent", b"\tA/1 \"x\"\\ \x01\x7f\xff "), (b"Referer", b""), (b"CF-Worker", b"w.example"), (b"Content-Type", b" "), (b"content-type", b""),
        (b"X", b"y"),
    ];
    let who = Who { ip: b"203.0.113.7", host: b"a.example", uri: b"/x?a=\"", method: b"GET", headers: &headers, agent: b"A", fingerprint: b"1|T" };
    let v = Verdict { hits: vec![of(404, Mode::Logonly, "WAF_X:\n")], head: Some(0), evidence: Vec::new() };
    let t = Told::of(&v, None, true).unwrap();
    assert!(t.from.is_none() && !t.identity());
    // (a header that is there once and empty is there; twice and empty, it is not)
    assert_eq!(
        t.push(&who),
        b"{\"ip\":\"203.0.113.7\",\"action\":\"logonly\",\"ttl_sec\":600,\"reason\":\"WAF_X:\\n\",\"host\":\"a.example\",\"uri\":\"\\/x?a=\\\"\",\"method\":\"GET\",\
\"waf_rule_id\":404,\"ua\":\"A\\/1 \\\"x\\\"\\\\ \\u0001\\u007f\xff\",\"referer\":\"\",\"fingerprint\":\"1|T\"}"
    );
    let long = [b'u'; 300];
    let o = t.refused(&Who { agent: &long, ..who }, 403);
    let want = format!(
        "{{\"ip\":\"203.0.113.7\",\"host\":\"a.example\",\"uri\":\"\\/x?a=\\\"\",\"method\":\"GET\",\"status\":403,\"reason\":\"WAF_X:\\n\",\"waf_rule_id\":404,\"ua\":\"{}\"}}",
        "u".repeat(256)
    );
    assert_eq!(String::from_utf8(o).unwrap(), want);
    // the Worker's zone only where 337 says that Cloudflare sent it
    let v = Verdict { hits: vec![of(337, Mode::Logonly, "WAF_CF_NOCLIENT"), of(531, Mode::Logonly, "WAF_WISHLIST_CRAWL:CRAWLER")], head: Some(0), evidence: Vec::new() };
    let t = Told::of(&v, None, false).unwrap();
    assert!(t.identity());
    let p = String::from_utf8_lossy(&t.push(&who)).into_owned();
    assert!(p.contains("\"cf_worker\":\"w.example\"") && p.contains("\"also_rule_ids\":[531]"), "{p}");
    // a client who has solved a challenge: another hit heads it, and it is what the verdict says then
    let v = Verdict { hits: vec![of(1, Mode::Challenge, "WAF_A"), of(337, Mode::Logonly, "WAF_B")], head: Some(0), evidence: Vec::new() };
    let c = Cleared { head: 1, action: Mode::Logonly, converted: true };
    let t = Told::of(&v, Some(&c), true).unwrap();
    assert_eq!((t.by.id, t.action, t.from, t.identity()), (337, Mode::Logonly, Some(Mode::Challenge), false));
    let t = Told::of(&v, Some(&c), false).unwrap();
    assert_eq!((t.by.id, t.action, t.from), (1, Mode::Challenge, None));
    assert!(Told::of(&Verdict::default(), None, false).is_none());
}

/// Whatever the target is, a crawler stays on this site, and comes back with nothing for the cart.
#[test]
fn always_a_path_of_this_site() {
    let mut seed = 20_270_101u64;
    let mut pick = |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n
    };
    let parts: [&[u8]; 16] =
        [b"/", b"\\", b"?", b"&", b"=", b"add-to-cart", b"%", b"%2f", b"[", b"]", b"+", b"http://", b":", b"a", b"\xff", b"%61dd-to-cart"];
    for _ in 0..200_000 {
        let target: Vec<u8> = (0..pick(9)).flat_map(|_| parts[pick(parts.len())].to_vec()).collect();
        let to = without_cart(&target);
        assert!(to.starts_with(b"/") && !matches!(to.get(1), Some(b'/' | b'\\')), "{target:?} {to:?}");
        assert_eq!(without_cart(&to), to, "{target:?}");
    }
}
