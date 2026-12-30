//! The reader of a request's fields (`src/fields.rs`): by hand, and on made-up requests
//! against `cfm_body`'s scanner, with `CFM_WAF_LUA` against the reader CFM had (`frozen_fields.lua`) and the
//! requests it kept with what PHP registered of each, and with `CFM_BODY_PHP=1` against
//! a real PHP (`make test-rust` sets both; what they need missing FAILS then).
use cfm_waf::fields::{named, php_name, From, Parts, Posted};
use cfm_waf::{form, Asked};
use lua::{hex, unhex, Gen};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

#[allow(dead_code)]
mod lua;

#[derive(Clone, Debug)]
struct Req {
    method: &'static str,
    query: Vec<u8>,
    /// each line of it
    ct: Vec<Vec<u8>>,
    body: Vec<u8>,
}

fn with<T>(r: &Req, f: impl FnOnce(&Asked) -> T) -> T {
    let headers: Vec<(&[u8], &[u8])> = r.ct.iter().map(|v| (&b"Content-Type"[..], &v[..])).collect();
    f(&Asked {
        method: r.method.as_bytes(),
        query: Some(&r.query),
        body: Some(&r.body),
        headers: &headers,
        ..Asked::default()
    })
}

/// (from, name, value) each
type Fields = Vec<(From, Vec<u8>, Vec<u8>)>;

fn read(r: &Req) -> (Fields, Option<Parts>) {
    with(r, |q| {
        let p = Posted::of(q);
        let one = |f: cfm_waf::fields::Field| {
            let of = if f.from == From::Query { &r.query } else { &r.body };
            let (raw, v) = (&of[f.at.clone()], f.value().into_owned());
            assert!(v == raw || v == *form::decode(raw));
            (f.from, f.name.into_owned(), v)
        };
        let all = p.each(q).map(one).collect();
        (all, if let Posted::Multipart(p) = p { Some(p) } else { None })
    })
}

fn post(ct: &str, body: impl Into<Vec<u8>>) -> Req {
    Req { method: "POST", query: Vec::new(), ct: vec![ct.into()], body: body.into() }
}

fn names(r: &Req) -> String {
    let (all, _) = read(r);
    let one = |(_, k, v): &(_, Vec<u8>, Vec<u8>)| format!("{}={}", k.escape_ascii(), v.escape_ascii());
    all.iter().map(one).collect::<Vec<_>>().join(" ")
}

const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn by_hand() {
    let mut r = post(FORM, "a=1&&b+c=%41+&=x&d&a=2");
    r.query = b"q=1%zz&=".to_vec();
    assert_eq!(names(&r), "q=1%zz = a=1 b c=A  =x d= a=2");
    for ct in ["Application/X-WWW-form-urlencoded,x", "\t application/x-www-form-urlencoded; charset=x "] {
        assert_eq!(names(&post(ct, "a=1")), "a=1");
    }
    for ct in ["", "text/plain", "application/x-www-form-urlencodedx", "multipart/form-data", "multipart/form-data; boundary"] {
        assert_eq!(names(&post(ct, "a=1")), "", "{ct}");
    }
    r.method = "GET";
    assert_eq!(names(&r), "q=1%zz =");
    // lines of one header are one to PHP
    let mut r = post("multipart/form-data", "--b\nContent-Disposition:x;name=a\n\nv\n--b--\n");
    r.ct.extend([b" ".to_vec(), b"boundary=b\t".to_vec()]);
    assert_eq!(names(&r), "a=v");

    let ct = "multipart/form-data; boundary=\"b\"";
    let part = |head: &str, v: &str| format!("--b\r\nContent-Disposition: form-data; {head}\r\n\r\n{v}\r\n");
    for (body, want) in [
        (part("name=\"a\"", "1") + &part("name=b", "2\r") + "--b--", "a=1 b=2\\r"),
        ("--b\ncontent-disposition:name=x;name='a\\'\\\\b\\c'\n\nv".into(), "a\\'\\\\b\\\\c=v"),
        ("--b\nContent-Disposition: name=\"act\n ion\"\n\nv\n--bX".into(), "act ion=v"),
        ("--b\nX: 1\nContent-Disposition: name=a\nContent-Disposition: name=b\n\nv\r\n--".into(), "a=v"),
        // what is no line of the boundary, no header, no part
        ("--bX\n\n--b--\n--b\nnone\n\n--b \n".into(), ""),
        // PHP reads no further than a part with neither name
        ("--b\nContent-Disposition: x\n\n--b\n".to_string() + &part("name=a", ""), ""),
        (part("name=", "1") + &part("name=a;filename=x", "2") + &part("name=\"\"", "3"), ""),
    ] {
        assert_eq!(names(&post(ct, body.clone())), want, "{body:?}");
    }
    let (_, p) = read(&post(ct, part("name=a; filename=x", "12") + &part("filename=\"\"", "") + &part("name=b", "3")));
    let p = p.unwrap();
    assert!(!p.again && !p.over);
    let of = |i: usize| (p.parts[i].filename.as_deref(), p.parts[i].name.as_deref(), p.parts[i].at.len());
    assert_eq!(p.parts.len(), 3);
    assert_eq!(of(0), (Some(&b"x"[..]), Some(&b"a"[..]), 3));
    assert_eq!(of(1), (Some(&b""[..]), None, 1));
    assert_eq!(of(2), (None, Some(&b"b"[..]), 1));
}

#[test]
fn php_names() {
    for (sent, php) in [
        ("a", "a"), ("  a b.c", "a_b_c"), ("a[b]", "a"), ("a.b[c.d]e", "a_b"), ("a[b.c [d", "a_b_c__d"),
        ("a\0b", "a"), ("a[\0]", "a_"), ("\ta", "\ta"), ("a]b", "a]b"),
        // none to PHP
        ("", ""), ("  ", ""), ("[a]", ""), ("[a", "_a"),
    ] {
        assert_eq!(&*php_name(sent.as_bytes()), php.as_bytes(), "{sent:?}");
        let body = cfm_body::php_key(sent.as_bytes());
        assert_eq!(body.is_some(), form::registers(sent.as_bytes()), "{sent:?}");
        assert!(body.is_none_or(|b| b == php.as_bytes()), "{sent:?}");
    }
}

const FIELD: [&str; 22] = [
    "action", "string_ids", "pagename", "a", "a.b", "a b", "a[b", "a[b]", "a[b[c", "\taction", " action", "act\0ion",
    "wc[reset[password", "x", "", "[a]", "MAX_FILE_SIZE", "max_file_size", "a]b", "a\\\"b", "a;b", "f[]",
];
const VALUE: [&str; 14] =
    ["v", "lostpassword", "[680]", "", "a\r", "x--b", "\r\n", "1\x002", "a\n--", "a\n-", "\n", "100", "-1", "x\n--bX"];
const BOUNDARY: [&str; 8] = ["b", "----WebKitFormBoundaryX", "a b", "x;y", "", "'q'", "b\\", "--"];

fn made_form(g: &mut Gen) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..g.next(7) {
        for of in [&FIELD[..], &VALUE[..]] {
            for c in of[g.next(of.len())].bytes() {
                match c {
                    b' ' if g.next(2) == 0 => out.push(b'+'),
                    b'&' | b'%' | b'+' | b'\0' | b' ' | b'\r' | b'\n' => out.extend(format!("%{c:02X}").bytes()),
                    _ if g.next(6) == 0 => out.extend(format!("%{c:02x}").bytes()),
                    _ => out.push(c),
                }
            }
            if of.len() == FIELD.len() {
                out.extend_from_slice(g.of(&[b"=", b"=", b"=", b"", b"==", b"%", b"%4"]));
            }
        }
        out.extend_from_slice(g.of(&[b"&", b"&", b"&&", b";"]));
    }
    out
}

fn made_parts(g: &mut Gen, b: &str) -> Vec<u8> {
    let mut out = String::new();
    let nl = |g: &mut Gen| ["\r\n", "\r\n", "\n"][g.next(3)];
    let line = |g: &mut Gen, b: &str| {
        let x = ["", "", "", "", "", "", "X", "--", "\0z", " ", "\r"][g.next(11)];
        format!("--{b}{x}")
    };
    if g.next(5) == 0 {
        out += ["preamble", "x", "--"][g.next(3)];
        out += nl(g);
    }
    let many = if g.next(40) == 0 { 18 + g.next(8) } else { 0 };
    for i in 0..many + 1 + g.next(4) {
        out += &line(g, b);
        out += nl(g);
        if i < many {
            out += &format!("Content-Disposition: form-data; name=\"f{i}\"; filename=\"a{i}.txt\"\n\n{}\n", VALUE[g.next(14)]);
            continue;
        }
        for _ in 0..g.next(4) {
            match g.next(12) {
                0..=6 => {
                    let q = ["\"", "\"", "'", ""][g.next(4)];
                    let mut l = ["Content-Disposition", "content-disposition", "Content-Disposition ", "X-CD", "Content-Disposition"]
                        [g.next(5)]
                    .to_string();
                    l += [": ", ":", ":\t", ": form-data; ", ": form-data; ", ": x=\"\\\\\"; ", ": x='a;b';"][g.next(7)];
                    for _ in 0..1 + g.next(3) {
                        l += ["name", "name", "NAME", "name ", " name", "filename", "FileName", "x"][g.next(8)];
                        l += ["=", "=", "=", "==", " =", "= ", ""][g.next(7)];
                        l += &format!("{q}{}{q}", FIELD[g.next(FIELD.len())]);
                        l += ["; ", ";", ";;", "; \t", " ", ";\r\n "][g.next(6)];
                    }
                    if g.next(8) == 0 {
                        let at = g.next(l.len());
                        if l.is_char_boundary(at) {
                            l.insert_str(at, &(nl(g).to_string() + ["", " ", "\t"][g.next(3)]));
                        }
                    }
                    out += &l;
                }
                7 => {
                    let n = [5117, 5120, 5122, 10240][g.next(4)];
                    out += &format!("X: {}Content-Disposition: form-data; name=\"{}\"", "p".repeat(n - 3), FIELD[g.next(6)]);
                }
                8 => out += &format!("X: a\0Content-Disposition: name=\"{}\"", FIELD[g.next(6)]),
                n => out += ["Content-Type: text/plain", "nocolon", " cont"][n - 9],
            }
            out += nl(g);
        }
        if g.next(7) == 0 {
            let f = ["", "", "a.txt", "shell.php", "C:\\x\\y.phtml", "a\\\"b"][g.next(6)];
            out += &format!("Content-Disposition: form-data; name=\"{}\"; filename=\"{f}\"", FIELD[g.next(FIELD.len())]);
            out += nl(g);
        }
        if g.next(10) > 0 {
            out += nl(g);
        }
        if g.next(6) > 0 {
            out += VALUE[g.next(VALUE.len())];
            out += ["", "", "\r"][g.next(3)];
            out += nl(g);
        }
    }
    if g.next(8) == 0 {
        // a file cut short, with a part about where PHP goes on
        let size = ["1000", "1", "0", "-5", "x", " 7", "+9", "99999999999999999999"][g.next(8)];
        out += &format!("--{b}\nContent-Disposition: form-data; name=\"max_File_size\"\n\n{size}\n");
        out += &format!("--{b}\nContent-Disposition: form-data; name=\"big\"; filename=\"big.bin\"\n\n");
        out += &match g.next(3) {
            0 => "A".repeat(2 * 5119 + [0, 0, 5120, 1, 2][g.next(5)] - usize::from(g.next(4) == 0)),
            1 => "A".repeat(12000) + "\n" + &"B".repeat(5120),
            _ => format!("--{b}\n").repeat(1 + g.next(30)),
        };
        out += &match g.next(3) {
            0 => format!("--{b}\0{}", "C".repeat(5120usize.saturating_sub(b.len() + 3))),
            _ => format!("--{b}\r\n"),
        };
        let file = ["", "; filename=\"shell.php\""][g.next(2)];
        out += &format!("Content-Disposition: form-data; name=\"{}\"{file}\r\n\r\nv\r\n", FIELD[g.next(6)]);
    }
    if g.next(5) > 0 {
        out += &format!("--{b}--");
        out += ["", "\r\n", "\n"][g.next(3)];
    }
    out.into_bytes()
}

/// `long`: with boundaries as long as PHP's buffer (5120), too. It takes none over 5116; the
/// Lua reads the lines of a body with one a byte or two otherwise than PHP from 5115 on.
fn made(g: &mut Gen, long: bool) -> Req {
    let query = if g.next(3) == 0 { made_form(g) } else { Vec::new() };
    let query = String::from_utf8(query).unwrap().replace('\t', "%09").into_bytes();
    let method = ["POST", "POST", "POST", "POST", "POST", "POST", "PUT"][g.next(7)];
    if g.next(4) == 0 {
        let ct = [FORM, FORM, "application/x-www-form-urlencoded; x=multipart/form-data", "Application/X-WWW-Form-Urlencoded,x", "text/plain"];
        return Req { method, query, ct: vec![ct[g.next(5)].into()], body: made_form(g) };
    }
    let b = match g.next(60) {
        0 if long => "L".repeat(5110 + g.next(12)),
        _ => BOUNDARY[g.next(BOUNDARY.len())].into(),
    };
    let ct = ["multipart/form-data; ", "multipart/form-data;", "Multipart/Form-Data; ", "multipart/form-data, "][g.next(4)];
    let ct = ct.to_string()
        + &match g.next(6) {
            0 | 1 => format!("boundary={b}"),
            2 => format!("boundary=\"{b}\""),
            3 => format!("BOUNDARY={b}"),
            4 => format!("boundary=\"{b}\"; boundary=zz"),
            _ => format!("x=boundary; boundary={b}"),
        };
    let mut body = made_parts(g, &b);
    for _ in 0..g.next(3) {
        let at = g.next(body.len());
        match g.next(3) {
            0 => drop(body.remove(at)),
            1 => body.insert(at, b"\r\n\0-=;\"' "[g.next(9)]),
            _ => body.truncate(body.len() - g.next(12).min(body.len() - 1)),
        }
    }
    Req { method, query, ct: vec![ct.into()], body }
}

/// As `lua_twins.lua` says it.
fn told(r: &Req) -> String {
    let (fields, parts) = read(r);
    let mut out: Vec<String> = fields
        .iter()
        .map(|(from, k, v)| format!("{}{}={}", if *from == From::Query { 'q' } else { 'b' }, hex(k), hex(v)))
        .collect();
    if let Some(p) = parts {
        out.push(format!("{}{}", u8::from(p.again), u8::from(p.over)));
        out.extend(p.parts.iter().filter_map(|x| {
            let name = x.name.as_deref().map_or("-".into(), hex);
            Some(format!("f{}={name}={}={}", hex(x.filename.as_deref()?), x.at.start, x.at.end))
        }));
    }
    out.join(" ")
}

/// Each value behind its length.
fn sent(r: &Req) -> Vec<u8> {
    let mut all: Vec<&[u8]> = vec![r.method.as_bytes(), &r.query, &r.body];
    all.extend(r.ct.iter().map(|v| &v[..]));
    all.iter().flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()
}

/// A request, for a person: not one of thousands of the same bytes.
fn said(r: &Req) -> String {
    let short = |s: &[u8]| {
        let s = s.escape_ascii().to_string();
        if s.len() > 3000 { format!("{} ... {}", &s[..1500], &s[s.len() - 1500..]) } else { s }
    };
    format!("{}\n{}\n{}", short(&r.ct.concat()), short(&r.query), short(&r.body))
}

fn count(var: &str, n: usize) -> usize {
    std::env::var(var).ok().and_then(|n| n.parse().ok()).unwrap_or(n)
}

fn seed() -> u64 {
    std::env::var("CFM_WAF_SEED").ok().and_then(|n| n.parse().ok()).unwrap_or(0x9E37_79B9_7F4A_7C15)
}

/// Every field, value, file, and where each stands, in the Lua's order.
#[test]
fn as_cfms_lua() {
    let mut g = Gen(seed());
    let all: Vec<Req> = (0..count("CFM_WAF_N", 20_000)).map(|_| made(&mut g, false)).collect();
    let asked: Vec<_> = all.iter().map(|r| ("fields", sent(r))).collect();
    let Some(lua) = lua::ask(&asked) else { return };
    let (mut again, mut over, mut files, mut fields) = (0, 0, 0, 0);
    for (r, lua) in all.iter().zip(&lua) {
        assert!(told(r) == *lua, "{}", said(r));
        let (f, p) = read(r);
        let p = p.unwrap_or_default();
        again += usize::from(p.again);
        over += usize::from(p.over);
        files += p.parts.iter().filter(|p| p.filename.is_some()).count();
        fields += f.len();
    }
    let n = all.len();
    assert!(again > n / 100 && files > n / 10 && fields > n, "{n}: {fields} fields, {files} files, {again} again, {over} over");
}

/// What a PHP registered: get and post, each name's last value (`None`: an array), and the
/// names of its files.
#[derive(Debug, Default)]
struct Php {
    fields: BTreeMap<(bool, Vec<u8>), Option<Vec<u8>>>,
    files: Vec<Vec<u8>>,
}

/// PHP's value is the last read, and no name is one PHP did not register; of a body read
/// more than once, PHP's is one of them.
fn as_php(r: &Req, php: &Php, from_known: bool) {
    let (fields, parts) = read(r);
    let parts = parts.unwrap_or_default();
    let mut ours: BTreeMap<(bool, Vec<u8>), Vec<&[u8]>> = BTreeMap::new();
    for (from, k, v) in fields.iter().filter(|f| form::registers(&f.1)) {
        let from = from_known && *from == From::Body;
        ours.entry((from, php_name(k).into_owned())).or_default().push(v);
    }
    let what = || format!("{}\n{php:?}\n{fields:?}", said(r));
    for (k, v) in &php.fields {
        let ours = ours.get(k).unwrap_or_else(|| panic!("no {k:?} in {}", what()));
        let Some(v) = v else { continue };
        let read = if parts.again { &ours[..] } else { &ours[ours.len() - 1..] };
        assert!(read.contains(&&v[..]), "{k:?} of {}", what());
    }
    // PHP takes no boundary that long, and this reads its parts all the same
    if !parts.again && r.ct[0].len() < 5110 {
        for k in ours.keys() {
            assert!(php.fields.contains_key(k), "{k:?} is not in PHP's {}", what());
        }
    }
    let base = |f: &[u8]| f.rsplit(|c| b"/\\".contains(c)).next().unwrap_or(b"").to_vec();
    let mut ours: Vec<_> = parts.parts.iter().filter_map(|p| p.filename.as_deref().map(base)).collect();
    for f in &php.files {
        let i = ours.iter().position(|o| o == f).unwrap_or_else(|| panic!("no file {f:?} in {}", what()));
        ours.swap_remove(i);
    }
}

fn has(r: &Req, names: &str) -> String {
    let all: Vec<&[u8]> = names.split(',').map(str::as_bytes).collect();
    let (found, first) = with(r, |q| named(q, &all));
    let at: Vec<_> = (0..64).filter(|i| found >> i & 1 == 1).map(|i| (i + 1).to_string()).collect();
    format!("{}={}", at.join(","), first.map_or("-".into(), |v| hex(&v)))
}

#[test]
fn names_of_a_form() {
    let of = |ct: &str, body: &str| has(&Req { query: b"action=q&log=1".to_vec(), ..post(ct, body) }, "action,email,your-name,log");
    assert_eq!(of(FORM, "Email=a&your-name[]=b&x=1"), "2,3=-");
    assert_eq!(of(FORM, "action=a+b&log&ACTION=a%20b"), "1,4=612062");
    assert_eq!(of(FORM, "action=a&action=b"), "1=-");
    assert_eq!(of(FORM, "action="), "1=");
    assert_eq!((&of("application/json", "{\"action\":1}")[..], &of(FORM, "")[..]), ("=-", "=-"));
    let parts = "--b\r\nContent-Disposition: form-data; name=action\r\n\r\ngo\r\n--b\r\nContent-Disposition: form-data; name=email; filename=a\r\n\r\nx\r\n--b--";
    assert_eq!(of("multipart/form-data; boundary=b", parts), "1=676f");
    // of more than 64 names the first
    let many: Vec<String> = (0..70).map(|i| format!("n{i}")).collect();
    let r = post(FORM, "n63=1&n64=1&n69=1");
    assert_eq!(has(&r, &many.join(",")), "64=-");
    // and as CFM's log had them
    let mut g = Gen(seed());
    let made: Vec<Req> = (0..count("FIELDS_N", 3000)).map(|_| made(&mut g, false)).collect();
    // what the made ones are called
    let mut called = BTreeMap::new();
    for r in &made {
        for (_, k, _) in read(r).0.iter().filter(|f| f.0 == From::Body) {
            *called.entry(php_name(k).to_ascii_lowercase()).or_insert(0) += 1;
        }
    }
    let mut called: Vec<_> = called.into_iter().filter(|(k, _)| !k.is_empty() && k.iter().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(c))).collect();
    called.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let names: Vec<String> = called.into_iter().take(20).map(|(k, _)| String::from_utf8(k).unwrap()).collect();
    assert!(names.len() > 5, "{names:?}");
    let names = names.join(",");
    let ask = |r: &Req| ("named", [format!("{}:{names}", names.len()).into_bytes(), sent(r)].concat());
    let Some(lua) = lua::ask(&made.iter().map(ask).collect::<Vec<_>>()) else { return };
    let mut some = [0; 2];
    for (r, l) in made.iter().zip(&lua) {
        assert_eq!(&has(r, &names), l, "{names} {r:?}");
        some[0] += usize::from(!l.starts_with('='));
        some[1] += usize::from(!l.ends_with('-'));
    }
    assert!(some.iter().all(|n| n * 20 > made.len()), "{some:?} of {}", made.len());
}

/// The requests CFM kept with what PHP 8.3 registered of each.
#[test]
fn as_php_recorded() {
    let Some(n) = lua::ask(&[("fields_kept", b"0".to_vec())]) else { return };
    let n: usize = n[0].parse().unwrap();
    assert!(n >= 414);
    let asked: Vec<_> = (1..=n).map(|i| ("fields_kept", i.to_string().into_bytes())).collect();
    for line in lua::ask(&asked).unwrap() {
        let mut w = line.split('\t').map(str::to_string);
        let mut next = || unhex(&w.next().unwrap());
        let method = if next() == b"POST" { "POST" } else { "PUT" };
        let r = Req { method, query: next(), ct: vec![next()], body: next() };
        let mut php = Php::default();
        for x in w {
            match x.split_once('=').unwrap() {
                ("f", f) => php.files.push(unhex(f)),
                (k, v) => drop(php.fields.insert((false, unhex(k)), (v != "*").then(|| unhex(v)))),
            }
        }
        as_php(&r, &php, false);
    }
}

struct Server(Child, u16);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(n: u32) -> Server {
    let port = 20000 + ((std::process::id() * 8 + n) % 12000) as u16;
    let set = ["post_max_size=64M", "upload_max_filesize=64M", "max_file_uploads=20", "max_input_vars=100000", "file_uploads=1", "display_errors=0"];
    let child = Command::new("php")
        .arg("-n")
        .args(set.iter().flat_map(|s| ["-d", s]))
        .args(["-S", &format!("127.0.0.1:{port}"), concat!(env!("CARGO_MANIFEST_DIR"), "/tests/php_fields.php")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("CFM_BODY_PHP=1 but `php` does not run");
    let server = Server(child, port);
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return server;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("php -S did not listen on {port}");
}

fn ask_php(s: &Server, r: &Req) -> Php {
    let mut c = TcpStream::connect(("127.0.0.1", s.1)).unwrap();
    let mut head = format!("{} /?", r.method).into_bytes();
    head.extend_from_slice(&r.query);
    head.extend(format!(" HTTP/1.0\r\nHost: x\r\nContent-Length: {}\r\nContent-Type: ", r.body.len()).bytes());
    c.write_all(&[&head[..], &r.ct[0], b"\r\nConnection: close\r\n\r\n", &r.body].concat()).unwrap();
    let mut a = Vec::new();
    c.read_to_end(&mut a).unwrap();
    let a = String::from_utf8(a).unwrap();
    assert!(a.starts_with("HTTP/1.0 200"), "{a} to {}", said(r));
    let mut php = Php::default();
    for w in a.split_once("\r\n\r\n").unwrap().1.split_ascii_whitespace() {
        match w.split_once('=').unwrap_or_else(|| panic!("{a} to {}", said(r))) {
            ("f", f) => php.files.push(unhex(f)),
            (k, v) => {
                let v = (v != "*").then(|| unhex(v));
                php.fields.insert((k.starts_with('p'), unhex(&k[1..])), v);
            }
        }
    }
    php
}

#[test]
fn as_a_real_php() {
    if std::env::var("CFM_BODY_PHP").is_err() {
        return;
    }
    let n = count("CFM_BODY_PHP_N", 1000) as u32;
    std::thread::scope(|s| {
        for i in 0..3 {
            s.spawn(move || {
                let (php, mut g) = (start(i), Gen(seed() ^ (u64::from(i) + 1) << 32));
                for _ in 0..n {
                    let r = made(&mut g, true);
                    as_php(&r, &ask_php(&php, &r), true);
                }
            });
        }
    });
}

/// The module's own reader of the same bytes, which has its own PHP to agree with: the same
/// names and sizes of a body read once.
#[test]
fn as_the_scanner() {
    let needles = cfm_body::markers::Needles::new();
    let mut g = Gen(seed());
    let mut n = 0;
    for _ in 0..20_000 {
        let mut r = made(&mut g, true);
        r.method = "POST";
        r.query.clear();
        let limits = cfm_body::Limits { max_parts: 1 << 20, max_name: 1 << 20, ..Default::default() };
        let mut s = cfm_body::Scanner::new(&needles, &r.ct[0], limits, Default::default());
        s.feed(&r.body);
        let f = s.finish();
        let (fields, parts) = read(&r);
        if parts.as_ref().is_some_and(|p| p.again) || (parts.is_none() && fields.is_empty()) {
            continue;
        }
        let registered = |k: &Vec<u8>| form::registers(k);
        let ours: Vec<_> = fields.iter().filter(|f| registered(&f.1)).map(|f| (&f.1[..], f.2.len() as u64)).collect();
        let theirs: Vec<_> = f.parts.iter().filter(|p| !p.file && p.php_key.is_some()).map(|p| (&p.name[..], p.size)).collect();
        assert!(ours == theirs, "{}", said(&r));
        n += 1;
    }
    assert!(n > 15_000, "{n}");
}

/// What a part costs whose next one stands inside it is bounded, and so is a body of
/// nothing but boundaries.
#[test]
fn hostile_bodies() {
    let cut = |b: &str| {
        format!("--{b}\nContent-Disposition: name=MAX_FILE_SIZE\n\n1\n--{b}\nContent-Disposition: name=a; filename=a\n\nxx\n")
    };
    let part = "Content-Disposition: name=a\n\n";
    for (b, x) in [
        ("b", "--b\n".to_string()),
        ("b", "--b\0".into()),
        ("", "--\0".into()),
        ("", "--\n".into()),
        ("b", format!("--b\n{part}")),
        ("b", format!("--b\n{}{part}", "X: 1\n".repeat(20))),
        ("b", format!("--b\0{part}")),
        ("b", "Content-Disposition: name=a; filename=\"\"\n\n--b\n".into()),
        ("b", format!("--b\nContent-Disposition: name=a; filename=\"\"\n\n{}", "A".repeat(5120))),
        ("b", format!("--b\nContent-Disposition: name=a]; filename=x\n\n{}", "A".repeat(5120))),
        ("b", "--b\nContent-Disposition: name=\"".into()),
        ("b", format!("--b\nContent-Disposition: {}\n\n", "a='".repeat(900))),
        ("b", "-".into()),
        ("b", "\n".into()),
        ("b", "\0".into()),
    ] {
        for head in [String::new(), cut(b)] {
            let mut body = head.clone();
            while body.len() < 1 << 20 {
                body += &x;
            }
            let r = post(&format!("multipart/form-data; boundary={b}"), body);
            let t = std::time::Instant::now();
            let (f, p) = read(&r);
            let p = p.unwrap();
            // files that are not read may lie over one another
            let kept: usize = p.parts.iter().filter(|p| p.filename.is_none()).map(|p| p.at.len()).sum();
            assert!(kept <= 6 * r.body.len(), "{x:?}: {kept}");
            assert!(p.parts.len() < r.body.len() / 8 && f.len() <= p.parts.len());
            let ms = t.elapsed().as_millis();
            eprintln!("{:?} {} {ms} ms, {} parts, {} {}", &x[..x.len().min(30)], head.len(), p.parts.len(), p.again, p.over);
            assert!(ms < 400, "{x:?}: {ms} ms");
        }
    }
}
