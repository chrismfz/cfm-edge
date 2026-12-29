//! The CVE rules, which have no Lua in CFM any more (`frozen_cve.lua`), on what CFM's own tests had
//! asked that Lua: `fixtures/cve_cfm.tsv`, its answers with it. requests.rs and heads.rs have the
//! made-up requests.
use cfm_waf::{Asked, RuleSet};
use std::collections::BTreeMap;

#[allow(dead_code)]
mod lua;

const RULES: [u32; 43] = [
    10001, 10002, 10003, 10004, 10005, 10006, 10007, 10008, 10009, 10010, 10011, 10012, 10013, 10014, 10016, 10017, 10018, 10019,
    10020, 10021, 10022, 10023, 10024, 10025, 10026, 10027, 10028, 10029, 10030, 10031, 10032, 10033, 10034, 10036, 10037, 10038,
    10039, 10040, 10041, 10042, 10043, 10044, 10045,
];

fn load(ids: &[u32]) -> RuleSet {
    let read = |id: &u32| std::fs::read_to_string(format!("{}/tests/fixtures/rule-{id}.json", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let all: Vec<String> = ids.iter().map(read).collect();
    let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, all.join(",")).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

/// CFM's `body_budget`, which it tells the engine.
fn budget(types: &[&[u8]]) -> usize {
    let ct = types.iter().find(|t| !t.trim_ascii().is_empty()).map_or(String::new(), |t| String::from_utf8_lossy(t).to_lowercase());
    match () {
        _ if ct.contains("multipart/form-data") => 16384,
        _ if ct.contains("application/x-www-form-urlencoded") => 8192,
        _ if ct.contains("/json") || ct.contains("+json") => 32768,
        _ if ct.contains("/xml") || ct.contains("+xml") => 16384,
        _ => 2048,
    }
}

/// A line of the fixture: hex, and `(<back>,<n>)` for n bytes that stood <back> bytes before.
fn read(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for (i, part) in s.split('(').enumerate() {
        let mut hex = part;
        if i > 0 {
            let (copy, rest) = part.split_once(')').unwrap();
            let (back, n) = copy.split_once(',').unwrap();
            let (back, n): (usize, usize) = (back.parse().unwrap(), n.parse().unwrap());
            (0..n).for_each(|_| v.push(v[v.len() - back]));
            hex = rest;
        }
        v.extend(lua::unhex(hex));
    }
    v
}

/// A request's values: `unread`, `unmeasured` or nothing, the body, method, path, path as sent,
/// query, then the headers. In the fixture each stands behind its length.
fn parts(v: &[u8]) -> Vec<&[u8]> {
    let (mut p, mut at) = (Vec::new(), 0);
    while at < v.len() {
        let to = at + v[at..].iter().position(|&c| c == b':').unwrap();
        let end = to + 1 + std::str::from_utf8(&v[at..to]).unwrap().parse::<usize>().unwrap();
        p.push(&v[to + 1..end]);
        at = end;
    }
    p
}

/// What the engine says of it, as the fixture has it.
fn answer(s: &RuleSet, p: &[&[u8]]) -> String {
    let headers: Vec<(&[u8], &[u8])> = p[6..].chunks(2).map(|h| (h[0], h[1])).collect();
    let named = |n: &str| headers.iter().filter(|h| h.0.eq_ignore_ascii_case(n.as_bytes())).map(|h| h.1).collect::<Vec<_>>();
    let a = s.ask(&Asked {
        method: p[2],
        uri: Some(p[3]),
        raw_uri: Some(p[4]),
        query: Some(p[5]),
        host: Some(b"example.gr"),
        cookie: named("cookie").first().copied(),
        body: Some(p[1]),
        body_budget: budget(&named("content-type")),
        body_unread: p[0] == b"unread",
        body_unmeasured: p[0] == b"unmeasured",
        headers: &headers,
        ..Asked::default()
    });
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?} {}", show(p));
    // 10011's is only one where the request is not 10042's
    let mut all: Vec<String> = a.hits.iter().filter(|h| !(h.id == 10011 && h.number == 1)).map(|h| {
        let number = match h.number {
            0 => String::new(),
            n if matches!(h.id, 10032 | 10033) => format!("/{n}"),
            _ => "/1".into(),
        };
        let value = if matches!(h.id, 10034 | 10036) && !h.value.is_empty() { format!("!{}", lua::hex(&h.value)) } else { String::new() };
        format!("{}={}{number}{value}", h.id, h.tag)
    }).collect();
    all.sort();
    all.join(" ")
}

fn show(p: &[&[u8]]) -> String {
    p.iter().map(|v| v[..v.len().min(900)].escape_ascii().to_string()).collect::<Vec<_>>().join(" | ")
}

fn ids(said: &str) -> impl Iterator<Item = u32> + '_ {
    said.split_whitespace().map(|w| w[..5].parse().unwrap())
}

fn fixture() -> impl Iterator<Item = (Vec<u8>, &'static str)> {
    include_str!("fixtures/cve_cfm.tsv").lines().filter(|l| !l.starts_with('#')).map(|l| {
        let (line, want) = l.split_once('\t').unwrap();
        (read(line), want)
    })
}

#[test]
fn what_cfm_asked() {
    let s = load(&RULES);
    let mut n: BTreeMap<u32, usize> = BTreeMap::new();
    let (mut asked, mut said): (Vec<(&str, Vec<u8>)>, Vec<&str>) = (Vec::new(), Vec::new());
    for (v, want) in fixture() {
        let p = parts(&v);
        assert_eq!(answer(&s, &p), want, "{}", show(&p));
        ids(want).for_each(|id| *n.entry(id).or_default() += 1);
        asked.push(("cve_cfm", v));
        said.push(want);
    }
    assert!(n.len() == RULES.len() && asked.len() > 1300, "{} {n:?}", asked.len());
    // and the Lua still says so
    let Some(lua) = lua::ask(&asked) else { return };
    assert!(lua.iter().eq(said.iter()), "tests/frozen_cve.lua is not what it was");
}

/// How far into a body each of them reads: the same forms and uploads behind a field of so many
/// bytes. Some look for their page or action in the first 2 KB, the rest in all of it.
#[test]
fn how_far_they_read() {
    let s = load(&RULES);
    let (mut asked, mut said) = (Vec::new(), Vec::new());
    let mut n: BTreeMap<(usize, u32), usize> = BTreeMap::new();
    for (v, _) in fixture().filter(|(_, want)| !want.is_empty()) {
        let p = parts(&v);
        let types: Vec<&[u8]> = p[6..].chunks(2).filter(|h| h[0].eq_ignore_ascii_case(b"content-type")).map(|h| h[1]).collect();
        let start: Vec<u8> = match types[..] {
            [ct] if ct.starts_with(b"application/x-www-form-urlencoded") => b"zz=".to_vec(),
            [ct] if ct.starts_with(b"multipart/form-data; boundary=") && p[1].starts_with(b"--") => {
                [b"--", &ct[30..], b"\r\nContent-Disposition: form-data; name=\"zz\"\r\n\r\n"].concat()
            }
            _ => continue,
        };
        let end: &[u8] = if start.starts_with(b"zz") { b"&" } else { b"\r\n" };
        for far in [1500, 2100, 20_000] {
            let body = [&start[..], &vec![b'z'; far], end, p[1]].concat();
            if body.len() >= 32_768 {
                continue;
            }
            let length = body.len().to_string();
            let mut q = p.clone();
            q[1] = &body;
            for i in (6..q.len()).step_by(2).filter(|&i| p[i].eq_ignore_ascii_case(b"content-length")) {
                q[i + 1] = length.as_bytes();
            }
            let told = answer(&s, &q);
            ids(&told).for_each(|id| *n.entry((far, id)).or_default() += 1);
            asked.push(("cve_cfm", q.iter().flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()));
            said.push(told);
        }
    }
    let at = |far| n.keys().filter(|k| k.0 == far).map(|k| k.1).collect::<Vec<u32>>();
    let near = [10001, 10002, 10003, 10005, 10008];
    let whole = [
        10010, 10011, 10014, 10016, 10017, 10018, 10019, 10020, 10021, 10024, 10027, 10028, 10029, 10030, 10031, 10033, 10034,
        10036, 10038, 10039, 10040, 10041, 10043, 10044, 10045,
    ];
    let both: Vec<u32> = near.iter().chain(&whole).copied().collect();
    assert_eq!(at(20_000).iter().filter(|i| both.contains(i)).copied().collect::<Vec<_>>(), whole);
    assert_eq!(at(2100).iter().filter(|i| both.contains(i)).copied().collect::<Vec<_>>(), whole);
    assert_eq!(at(1500).iter().filter(|i| both.contains(i)).copied().collect::<Vec<_>>(), both);
    let Some(lua) = lua::ask(&asked) else { return };
    for ((l, e), (_, q)) in lua.iter().zip(&said).zip(&asked) {
        assert_eq!(l, e, "{}", show(&parts(q)));
    }
}
