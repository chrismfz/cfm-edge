//! The rules of CFM's fourth group without a Lua (`frozen_upload.lua`: on a body's bytes, and on
//! cfm_body's facts) on what CFM's own tests had asked that Lua: `fixtures/upload_cfm.tsv`, its
//! answers with it; and, with the Lua there, on bodies made of pieces of those. checks.rs,
//! names.rs, score.rs, hidden.rs, whole.rs, clients.rs and odd_uploads.rs have the made-up ones.
use cfm_body::markers::Needles;
use cfm_body::{Encoding, Limits, Policy, Scanner, Tap};
use cfm_waf::{Asked, Body, BodyStatus, Part, Request, RuleSet, Whole};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

#[allow(dead_code)]
mod lua;

const RULES: [u32; 17] = [401, 402, 403, 404, 405, 412, 414, 415, 416, 417, 426, 431, 434, 436, 437, 438, 439];
const FACTS: [u32; 3] = [418, 419, 420];

fn load(ids: &[u32]) -> RuleSet {
    let read = |id: &u32| std::fs::read_to_string(format!("{}/tests/fixtures/rule-{id}.json", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let rules: Vec<String> = ids.iter().map(read).collect();
    let s = RuleSet::load(format!(r#"{{"version": 1, "window": 32768, "rules": [{}]}}"#, rules.join(",")).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

struct Req {
    method: String,
    /// its Content-Type lines
    cts: Vec<String>,
    body: Vec<u8>,
}

/// `403` and `405`: the names of the signals and their points, as CFM's log has them.
fn words(tag: &str) -> String {
    let Some(bits) = tag.strip_prefix("OBFUSCATED_") else { return tag.into() };
    let bits = u32::from_str_radix(bits, 16).unwrap();
    #[rustfmt::skip]
    let signals = [
        ("LONG_B64", 2), ("B64_600", 1), ("BASE64_DECODE", 2), ("GZ", 2), ("ROT13", 1), ("HEX2BIN", 2),
        ("PREG_EVAL", 3), ("CHR_STORM", 2), ("ATOB", 2), ("NEW_FUNCTION", 3), ("FROMCHARCODE", 2),
        ("TEXTDECODER", 1), ("UINT8ARRAY", 1), ("XOR_LOOP", 3), ("EVAL", 3), ("HEX_STORM", 2),
    ];
    let on: Vec<_> = (0..16).filter(|i| bits >> i & 1 == 1).map(|i| signals[i]).collect();
    let names: Vec<&str> = on.iter().map(|s| s.0).collect();
    format!("OBFUSCATED:{}:score={}", names.join("+"), on.iter().map(|s| s.1).sum::<u32>())
}

/// What each rule says of it, in the first 32 KB, and those that could not say.
fn told(set: &RuleSet, needles: &Needles, r: &Req) -> (BTreeMap<u32, String>, Vec<u32>) {
    let ct = r.cts.iter().map(|c| c.trim_matches([' ', '\t'])).collect::<Vec<_>>().join(", ");
    let headers: Vec<(&[u8], &[u8])> = r.cts.iter().map(|c| (&b"Content-Type"[..], c.as_bytes())).collect();
    let whole = Whole::new(set, r.method.as_bytes(), &headers).map(|w| Rc::new(RefCell::new(w)));
    let limits = Limits { php_max_file_uploads: Limits::ALL_FILES, ..Limits::default() };
    let mut s = Scanner::new(needles, ct.as_bytes(), limits, Policy::default()).with_ranges(32768);
    if let Some(w) = whole.clone() {
        s = s.with_tap(move |t| match t {
            Tap::Part { inside, file, name, class } => w.borrow_mut().part(inside, file, name, class.name()),
            Tap::Bytes { inside, at, bytes } => w.borrow_mut().bytes(inside, at, bytes),
        });
    }
    s.feed(&r.body);
    let f = s.finish();
    if let Some(w) = &whole {
        w.borrow_mut().raw(&r.body);
        w.borrow_mut().finish();
    }
    let part = |r: &cfm_body::Range| (r.start as usize, r.end as usize, r.class.name());
    let at: Vec<_> = f.ranges.iter().map(part).collect();
    let of = |(p, &(start, end, class)): (_, &(usize, usize, _))| -> Part {
        let p: &cfm_body::Range = p;
        Part { file: p.file, name: &p.name, filename: &p.filename, ct: &p.ct, class, start, end }
    };
    let parts: Vec<Part> = f.ranges.iter().zip(&at).map(of).collect();
    let whole = whole.as_ref().map(|w| w.borrow());
    let (hits, nr) = set.eval(&Request {
        method: r.method.as_bytes(),
        headers: &headers,
        raw: &r.body[..r.body.len().min(32768)],
        body_len: r.body.len() as u64,
        body: match f.enc {
            Encoding::Multipart if f.glued => Body::SomeParts(&parts),
            Encoding::Multipart => Body::Parts(&parts),
            Encoding::Urlencoded => Body::Form,
            Encoding::Raw => Body::Other,
        },
        body_status: BodyStatus::Ok,
        whole: whole.as_deref(),
    });
    assert!(nr.is_empty() || f.glued, "{nr:?} {:?}", r.body.escape_ascii().to_string());
    let mut out: BTreeMap<u32, String> = hits.iter().filter(|h| !h.past).map(|h| (h.id, words(&h.tag))).collect();
    // CFM asks 417 where 404 has said nothing
    if out.contains_key(&404) {
        out.remove(&417);
    }
    (out, nr)
}

/// `<hex>` or `<n>*<hex>`, joined by a `.`
fn unpack(s: &str) -> Vec<u8> {
    let one = |t: &str| match t.split_once('*') {
        Some((n, h)) => lua::unhex(h).repeat(n.parse().unwrap()),
        None => lua::unhex(t),
    };
    s.split('.').flat_map(one).collect()
}

fn asked_of<T: AsRef<[u8]>>(parts: &[T]) -> Vec<u8> {
    parts.iter().flat_map(|p| [format!("{}:", p.as_ref().len()).as_bytes(), p.as_ref()].concat()).collect()
}

fn as_asked(r: &Req) -> Vec<u8> {
    let cts: String = r.cts.iter().map(|c| format!("{c}\n")).collect();
    asked_of(&[r.method.as_bytes(), cts.as_bytes(), &r.body[..r.body.len().min(32768)]])
}

fn recorded_requests() -> Vec<(Req, &'static str)> {
    let mut out = Vec::new();
    for l in include_str!("fixtures/upload_cfm.tsv").lines().filter(|l| l.starts_with("b\t")) {
        let f: Vec<&str> = l.split('\t').collect();
        let cts = String::from_utf8(lua::unhex(f[2])).unwrap();
        out.push((Req { method: f[1].into(), cts: cts.split_terminator('\n').map(String::from).collect(), body: unpack(f[3]) }, f[4]));
    }
    out
}

fn answers(s: &str) -> BTreeMap<u32, String> {
    s.split(' ').filter_map(|w| w.split_once('=')).map(|(id, tag)| (id.parse().unwrap(), tag.to_string())).collect()
}

/// Why the two may differ on this rule: a file that PHP does not store, which the Lua read and
/// the engine does not (`odd_uploads.rs` asks PHP); an archive, which cfm_body does not look into
/// unless its name is a script's (426); a file under 64 bytes, of which 412's Lua read on into the
/// next part.
fn excused(id: u32, r: &Req) -> bool {
    let has = |w: &[u8]| r.body.windows(w.len()).any(|x| x.eq_ignore_ascii_case(w));
    let tight: Vec<u8> = r.body.iter().copied().filter(|b| !b" \t".contains(b)).collect();
    let unnamed = tight.windows(6).any(|w| w.eq_ignore_ascii_case(b"name=\"") || w.eq_ignore_ascii_case(b"name=;"));
    let no_form = !r.cts.first().is_some_and(|c| c.trim_start().to_ascii_lowercase().starts_with("multipart/form-data"));
    let archive = [&b"PK\x03\x04"[..], b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"Rar!", b"7z\xbc\xaf"];
    [401, 402, 412, 415, 426].contains(&id) && (unnamed || no_form || has(b"]"))
        || id == 426 && archive.iter().any(|m| has(m))
        || id == 412 && r.body.windows(4).filter(|w| w == b"\r\n--").count() > 1
}

/// Of each rule: what the two say of it is the same, or a difference that is known. `broken`: the
/// body may be cut anywhere, and then only a real PHP knows what a part of it is (`odd_uploads.rs`).
fn same(ours: &BTreeMap<u32, String>, nr: &[u32], lua: &BTreeMap<u32, String>, r: &Req, broken: bool) -> usize {
    let mut known = 0;
    for id in RULES {
        let (a, b) = (ours.get(&id), lua.get(&id));
        // 412, 415, 417, 426: the Lua goes file by file (or field by field), a rule leg by leg;
        // and 415's short tags of a binary file are the Lua's code like any other
        if nr.contains(&id) || a == b || [412, 415, 417, 426].contains(&id) && a.is_some() && b.is_some() {
            continue;
        }
        let parted = broken && [401, 402, 412, 415, 417, 426].contains(&id) && r.cts.iter().any(|c| c.to_ascii_lowercase().contains("multipart"));
        assert!(parted || excused(id, r), "{id}: {a:?}, the Lua {b:?}: {} {:?} {:?}", r.method, r.cts, r.body.escape_ascii().to_string());
        known += 1;
    }
    known
}

#[test]
fn what_cfm_asked() {
    let (set, needles) = (load(&RULES), Needles::new());
    let mut n: BTreeMap<u32, usize> = BTreeMap::new();
    let (mut known, mut unread) = (0, 0);
    let all = recorded_requests();
    for (r, want) in &all {
        let (ours, nr) = told(&set, &needles, r);
        known += same(&ours, &nr, &answers(want), r, false);
        unread += usize::from(!nr.is_empty());
        ours.keys().for_each(|id| *n.entry(*id).or_default() += 1);
    }
    assert!(n.len() == RULES.len() && all.len() > 1000, "{} {n:?}", all.len());
    // each of them looked at
    assert_eq!((known, unread), (39, 13));
    // and the Lua still says so
    let asked: Vec<_> = all.iter().map(|(r, _)| ("upload_cfm", as_asked(r))).collect();
    let Some(lua) = lua::ask(&asked) else { return };
    assert!(lua.iter().map(String::as_str).eq(all.iter().map(|a| a.1)), "tests/frozen_upload.lua is not what it was");
}

/// Bodies made of the recorded ones: cut, joined, moved, a byte lost; under another's type.
#[test]
fn as_the_lua_says() {
    let (set, needles) = (load(&RULES), Needles::new());
    let all: Vec<Req> = recorded_requests().into_iter().map(|r| r.0).filter(|r| r.body.len() < 6000).collect();
    let mut g = lua::Gen(std::env::var("BODY_SEED").map_or(0x0012_4012, |n| n.parse().unwrap()));
    let rounds: usize = std::env::var("BODY_ROUNDS").map_or(40_000, |n| n.parse().unwrap());
    let mut made = Vec::new();
    for _ in 0..rounds {
        let (a, b) = (&all[g.next(all.len())], &all[g.next(all.len())]);
        let (i, j) = (g.next(a.body.len() + 1), g.next(b.body.len() + 1));
        let mut body = match g.next(6) {
            0 => [&a.body[..i], &b.body[j..]].concat(),
            1 => [&a.body[..], &b.body].concat(),
            2 => [&a.body[..i], &b.body, &a.body[i..]].concat(),
            3 => a.body[i..].to_vec(),
            4 => vec![b'.'; [2048, 8192, 16384, 32768][g.next(4)] - g.next(120)],
            _ => a.body.clone(),
        };
        if body.iter().all(|&c| c == b'.') {
            body.extend_from_slice(&a.body);
        }
        for _ in 0..g.next(3) {
            let at = g.next(body.len() + 1);
            match g.next(3) {
                0 if at < body.len() => _ = body.remove(at),
                1 => body.insert(at, g.of(&[b"<", b"?", b"$", b"(", b"\\", b"%", b"\"", b" ", b"\0", b"\n", b"."])[0]),
                _ => body.make_ascii_uppercase(),
            }
        }
        let cts = if g.next(4) == 0 { &b.cts } else { &a.cts };
        made.push(Req { method: a.method.clone(), cts: cts.clone(), body });
    }
    let asked: Vec<_> = made.iter().map(|r| ("upload_cfm", as_asked(r))).collect();
    let Some(lua) = lua::ask(&asked) else { return };
    let mut n: BTreeMap<u32, usize> = BTreeMap::new();
    let (mut known, mut unread) = (0, 0);
    for (r, l) in made.iter().zip(&lua) {
        let (ours, nr) = told(&set, &needles, r);
        known += same(&ours, &nr, &answers(l), r, true);
        unread += usize::from(!nr.is_empty());
        ours.keys().for_each(|id| *n.entry(*id).or_default() += 1);
    }
    println!("{n:?}, {known} known, {unread} unread");
    assert!(n.len() == RULES.len() && known * 20 < rounds && unread * 10 < rounds, "{n:?} {known} {unread}");
}

#[test]
fn what_cfm_asked_of_the_facts() {
    let set = load(&FACTS);
    let (mut n, mut asked, mut said) = (BTreeMap::new(), Vec::new(), Vec::new());
    for l in include_str!("fixtures/upload_cfm.tsv").lines().filter(|l| l.starts_with("f\t")) {
        let f: Vec<&str> = l.split('\t').collect();
        let v: Vec<Vec<u8>> = f[1..4].iter().map(|h| lua::unhex(h)).collect();
        let a = set.ask(&Asked {
            method: b"POST",
            uri: Some(b"/x.php"),
            raw_uri: (!v[1].is_empty()).then_some(&v[1][..]),
            query: Some(&v[2]),
            host: Some(b"example.gr"),
            body: Some(b"x"),
            body_budget: 2048,
            facts: Some(&v[0]),
            ..Asked::default()
        });
        assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?}");
        let mut all: Vec<String> = a.hits.iter().map(|h| format!("{}={}", h.id, h.tag)).collect();
        all.sort();
        // but for 418's EARLY_…_FILE, which the Lua did not know: in front of what 418 only logged
        let blocks = |w: &str| w.ends_with("_FILE") && !w.contains("_SG_");
        let early = all.iter().any(|w| w.starts_with("418=EARLY_"));
        all.retain(|w| !w.starts_with("418=EARLY_"));
        let want: Vec<&str> = f[4].split(' ').filter(|w| !early || !w.starts_with("418=") || blocks(w)).filter(|w| !w.is_empty()).collect();
        assert_eq!(all, want, "{:?} {:?}", v[0].escape_ascii().to_string(), v[1].escape_ascii().to_string());
        a.hits.iter().for_each(|h| *n.entry(h.id).or_insert(0) += 1);
        asked.push(("facts_cfm", asked_of(&v)));
        said.push(f[4]);
    }
    assert!(n.len() == 3 && asked.len() > 300, "{} {n:?}", asked.len());
    let Some(lua) = lua::ask(&asked) else { return };
    assert!(lua.iter().map(String::as_str).eq(said), "tests/frozen_upload.lua is not what it was");
}

/// The part that cfm_body keeps first in a long body's line is the one 419 blocks on: the two
/// run one fixture (`cfm_body/tests/rule419.rs`).
#[test]
fn rule_419_is_cfm_bodys() {
    let set = load(&[419]);
    let mut n = 0;
    for l in include_str!("../../cfm_body/tests/fixtures/rule419.txt").lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let dot = if f[1] == "-" { "" } else { "." };
        let marks = if f[3] == "-" { String::new() } else { format!("!{}", f[3].replace(',', "+")) };
        let line = format!("enc=mp bytes=200 n=1 closed=1 past=0 F:f:{dot}{}:-:{}:100{}{marks} us=1", f[1], f[0], if f[2] == "1" { "~mm" } else { "" });
        let a = set.ask(&Asked { method: b"POST", uri: Some(b"/"), body: Some(b"x"), facts: Some(line.as_bytes()), ..Asked::default() });
        assert_eq!(!a.hits.is_empty(), f[4] == "1", "{l}: {line}");
        n += 1;
    }
    assert!(n >= 110, "{n} rows");
}

/// The same of 418's block: the tag CFM blocks for is a file's, and not a call's (`_SG_`).
#[test]
fn rule_418_is_cfm_bodys() {
    let set = load(&[418]);
    let mut n = 0;
    for l in include_str!("../../cfm_body/tests/fixtures/rule418.txt").lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let marks = f[1].replace(',', "+");
        let past = f[1].split(',').next().unwrap();
        let line = format!("enc=mp bytes=90000 n=1 closed=1 past=1 pm=1 F:f:-:-:{}:89000!{marks}+past_{past} us=1", f[0]);
        let a = set.ask(&Asked { method: b"POST", uri: Some(b"/"), body: Some(b"x"), facts: Some(line.as_bytes()), ..Asked::default() });
        let blocks = a.hits.iter().any(|h| h.tag.ends_with("_FILE") && !h.tag.contains("_SG_"));
        assert_eq!(blocks, f[2] == "1", "{l}: {line} {:?}", a.hits);
        n += 1;
    }
    assert!(n >= 640, "{n} rows");
}

/// CFM's account takeover asks of an uploaded file what rule 419 does: would a web server run it?
#[test]
fn cfms_other_list_of_scripts() {
    let Ok(cfm) = std::env::var("CFM_WAF_LUA") else {
        return;
    };
    let go = std::fs::read_to_string(format!("{cfm}/internal/detectors/takeover/parse.go")).unwrap();
    let list = go.split_once("scriptExt = map[string]bool{").expect("scriptExt").1.split_once('}').unwrap().0;
    let theirs: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
    let script = |e: &str| cfm_body::rule419("jpeg", Some(e), true, &[]);
    assert!(theirs.len() == 21 && theirs.iter().all(|e| script(e)), "{theirs:?}");
    // every short name, for one that is only here
    let mut names = vec![String::new()];
    for _ in 0..3 {
        let more: Vec<String> = names.iter().flat_map(|n| (b'a'..=b'z').chain(b'0'..=b'9').map(move |c| format!("{n}{}", c as char))).collect();
        names.extend(more);
    }
    names.extend(["php2", "php3", "php4", "php5", "php6", "php7", "php8", "phps", "phar", "aspx", "jspx", "phtml", "shtml", "htaccess"].map(String::from));
    for n in names.iter().filter(|n| script(n)) {
        assert!(theirs.contains(&n.as_str()), "{n}");
    }
}

/// The six rules that rule 444 reads further for, in the order it asks.
const HIDDEN: [u32; 6] = [434, 431, 436, 439, 438, 437];

/// Rule 444 says what those six would, the first of them, if each read 32 KB.
#[test]
fn rule_444_is_the_six_reading_further() {
    let needles = Needles::new();
    let read = |id: &u32| std::fs::read_to_string(format!("{}/tests/fixtures/rule-{id}.json", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let raised: Vec<String> = HIDDEN.iter().map(|id| read(id).replace(r#""head": 2048"#, r#""head": 32768"#)).collect();
    let far = RuleSet::load(format!(r#"{{"version": 1, "window": 32768, "rules": [{}]}}"#, raised.join(",")).as_bytes());
    assert_eq!(far.rules.len(), 6, "{}", far.summary());
    let (near, deep) = (load(&HIDDEN), load(&[444]));
    let mut bodies: Vec<Vec<u8>> = recorded_requests().into_iter().map(|r| r.0.body).collect();
    let short: Vec<Vec<u8>> = bodies.iter().filter(|b| b.len() < 6000).cloned().collect();
    // one's shape behind another's, at every depth and across both limits
    let mut g = lua::Gen(0x0444);
    for _ in 0..3_000 {
        let pad = [0, 700, 2048, 9000, 32768][g.next(5)];
        let mut b = vec![b" .\na"[g.next(4)]; (pad + g.next(400)).saturating_sub(300)];
        b.extend_from_slice(&short[g.next(short.len())]);
        b.extend_from_slice(&short[g.next(short.len())]);
        bodies.push(b);
    }
    let (mut n, mut new) = (BTreeMap::new(), 0);
    for body in bodies {
        let r = Req { method: "POST".into(), cts: vec!["application/json".into()], body };
        let want = told(&far, &needles, &r).0;
        let first = HIDDEN.iter().find_map(|id| want.get(id).map(|tag| (*id, tag.clone())));
        let said = told(&deep, &needles, &r).0.remove(&444);
        assert_eq!(said, first.clone().map(|f| f.1), "{:?}", r.body.escape_ascii().to_string());
        if let Some((id, _)) = first {
            *n.entry(id).or_insert(0) += 1;
            new += usize::from(told(&near, &needles, &r).0.is_empty());
        }
    }
    println!("{n:?}, {new} that the six do not reach");
    assert!(n.len() == 6 && new > 150, "{n:?} {new}");
}

/// And the same shapes in a form's fields, decoded; one hit a request, an opener last.
#[test]
fn rule_444_in_a_form() {
    let (deep, needles) = (load(&[444]), Needles::new());
    let form = "application/x-www-form-urlencoded";
    let encoded = |v: &str| -> String { v.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02x}") }).collect() };
    let ask = |ct: &str, body: String| {
        let r = Req { method: "POST".into(), cts: vec![ct.into()], body: body.into_bytes() };
        told(&deep, &needles, &r).0.remove(&444).unwrap_or("-".into())
    };
    for (tag, v) in [
        ("FORM_SG_CALL", "<?php $_GET['a']($_POST['b']);"),
        ("FORM_SG_CALL", "$_SERVER [ 'HTTP_X' ] ("),
        ("FORM_CHAR_POOL", "$p[61].$p[7] . $p[34]"),
        ("FORM_DECODE_CHAIN", "eval(gzinflate(str_rot13(base64_decode('x'))))"),
        ("FORM_JS_HEX_OPENER", r"\x3c\x3fphp"),
    ] {
        for pad in [0, 9000, 32000] {
            let body = format!("a={}&b={}", "x".repeat(pad), encoded(v));
            assert_eq!(ask(form, body), tag, "{pad} {v}");
        }
        assert_eq!(ask(form, format!("a={}&b={}", "x".repeat(32768), encoded(v))), "-", "past 32 KB: {v}");
        // the bytes of two fields are not one value
        let (one, two) = v.split_at(v.len() / 2);
        assert_eq!(ask(form, format!("a={}&b={}", encoded(one), encoded(two))), "-", "{v}");
        // and no form is what says it is none
        assert_eq!(ask("application/json", format!("b={}", encoded(v))), "-", "{v}");
    }
    let two = format!("a=PD9waHAg&b={}", encoded("eval(gzinflate(str_rot13(base64_decode('x'))))"));
    assert_eq!(ask(form, two), "FORM_DECODE_CHAIN");
    for v in ["$_GET['a'] and $_POST['b']", "$p[1].$q[2].$p[3]", "base64_decode( $a ); strrev( $b )", "x3cx3fphp"] {
        assert_eq!(ask(form, format!("b={}", encoded(v))), "-", "{v}");
    }
}

/// Rule 446 (`templates.rs`) reads a multipart body's text fields, one at a time, and no file.
#[test]
fn rule_446_reads_no_file() {
    let (s, needles) = (load(&[446]), Needles::new());
    let ask = |a: &str, file: &str, b: &str| {
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"a\"{file}\r\n\r\nx {a}\r\n--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{b}\r\n--b--\r\n"
        );
        told(&s, &needles, &Req { method: "POST".into(), cts: vec!["multipart/form-data; boundary=b".into()], body: body.into_bytes() }).0
    };
    for v in ["{{config.items()}}", "<%= system('id') %>", "#set($e=$x.forName('x'))", "$class.inspect('x')"] {
        assert_eq!(ask(v, "", "").get(&446).map(|t| &t[..]), Some("EXPR"), "{v}");
        assert!(ask(v, "; filename=\"a.jpg\"\r\nContent-Type: image/jpeg", "").is_empty(), "{v}");
    }
    assert!(ask("{{ a", "", "|attr(x)").is_empty());
}

/// How far each reads: what it looks for at the very end of that, and a byte further on.
#[test]
fn how_far() {
    let (set, needles) = (load(&[&RULES[..], &[444]].concat()), Needles::new());
    let (form, text) = ("multipart/form-data; boundary=b", "text/plain");
    // 60 bytes of 439's: 4 `^`, 4 `.`, 10 `(` and no more
    let numbers = format!("((((((((((1^1^1^1^1.1.1.1.1{}", ")".repeat(33));
    let hidden = "eval(base64_decode(gzinflate(";
    let sent = "$_POST <?php eval(";
    let cases = [
        (402, form, 2048, "<?php"),
        (403, form, 8192, hidden),
        (404, text, 2048, sent),
        (405, text, 8192, hidden),
        (417, text, 32768, sent),
        (431, text, 2048, "$p[1].$p[2].$p[3]"),
        (434, text, 2048, "$_GET[c]("),
        (436, text, 2048, "strrev(hex2bin(gzinflate("),
        (437, text, 2048, r"\x3c\x3fphp"),
        (438, text, 2048, " PD9waHA"),
        (439, text, 2048, &numbers),
        (444, text, 32768, "$p[1].$p[2].$p[3]"),
        (444, text, 32768, "$_GET[c]("),
        (444, text, 32768, "strrev(hex2bin(gzinflate("),
        (444, text, 32768, r"\x3c\x3fphp"),
        (444, text, 32768, " PD9waHA"),
        (444, text, 32768, &numbers),
    ];
    for (id, ct, far, what) in cases {
        for (more, hit) in [(0, true), (1, false)] {
            let mut body = vec![b' '; far - what.len() + more];
            body.extend_from_slice(what.as_bytes());
            let r = Req { method: "POST".into(), cts: vec![ct.into()], body };
            assert_eq!(told(&set, &needles, &r).0.contains_key(&id), hit, "{id}: {more} past {far}");
        }
    }
}
