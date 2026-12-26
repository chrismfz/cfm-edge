//! Hellos broken in every way, through tests/cfm_ja4.lua and through this crate:
//! one disagreement fails. That Lua is the one CFM ran until 2026-12-26 (its
//! edge-native/0004-client-hello-fingerprints), frozen: the values must stay
//! what they were, or a client's changes under everything that logged it. A
//! change meant to be one changes both. Needs luajit, with `CFM_FP_LUA=1`
//! (`make test-rust` sets it; a missing luajit then FAILS). `CFM_FP_N` hellos
//! (20000).
mod common;
use cfm_fp::{compute, Hello};
use common::*;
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
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1)).map(|_| self.below(256) as u8).collect()
    }
    /// 16 bits: GREASE, nearly GREASE, small, anything
    fn word(&mut self) -> u16 {
        let any = self.below(65536) as u16;
        match self.below(5) {
            0 => (any & 0xf0 | 0x0a) * 0x0101,
            1 => any & 0xf0f0 | 0x0a0a,
            2 => any & 0x3f,
            3 => 0x0300 | any & 7,
            _ => any,
        }
    }
    fn words(&mut self, most: usize) -> Vec<u8> {
        let v: Vec<u16> = (0..self.below(most + 1)).map(|_| self.word()).collect();
        u16s(&v)
    }
    /// Bytes changed, cut, repeated or put in.
    fn spoil(&mut self, b: &mut Vec<u8>) {
        for _ in 0..1 + self.below(3) {
            let at = self.below(b.len() + 1);
            match self.below(4) {
                0 => b.truncate(at),
                1 => b.insert(at, self.below(256) as u8),
                2 if at < b.len() => drop(b.remove(at)),
                _ if at < b.len() => b[at] = [0, 1, 0xff, 0x0a, self.below(256) as u8][self.below(5)],
                _ => (),
            }
        }
    }
    fn params(&mut self) -> Vec<u8> {
        let mut p = if self.one_in(3) { vec![] } else { chromium_params() };
        for _ in 0..self.below(6) {
            let id = match self.below(6) {
                0 => 31 * self.below(1 << 30) as u64 + 27,
                1 => 0xff04_de1b,
                2 => 0x3127,
                3 => self.0 >> 2 >> self.below(62), // of every length
                _ => self.below(0x22) as u64,
            };
            let mut value = if self.one_in(2) { varint(self.0 >> 2 >> self.below(62)) } else { self.bytes(9) };
            if id == 0x11 && !self.one_in(4) {
                value = (0..4 * self.below(5)).map(|_| [0x0a, 0x1a, 1, 0xfa][self.below(4)]).collect();
            }
            // sometimes one that is there: a repeated parameter
            if self.one_in(3) || !p.iter().any(|q| q.0 == id) {
                p.push((id, value));
            }
        }
        for i in (1..p.len()).rev() {
            p.swap(i, self.below(i + 1));
        }
        let mut out: Vec<u8> = p.iter().flat_map(|(id, v)| param(*id, v)).collect();
        if self.one_in(4) {
            self.spoil(&mut out);
        }
        if self.one_in(8) {
            // a number in more bytes than it needs
            out.extend([0x40, 0x21, 0x80, 0, 0, 1, 7]);
        }
        out
    }
    fn extensions(&mut self) -> Vec<(u16, Vec<u8>)> {
        let mut e = chrome_extensions();
        e.retain(|_| !self.one_in(6));
        for _ in 0..self.below(5) {
            let kind = [0, 13, 16, 28, 41, 42, 43, 57, 57, self.word()][self.below(10)];
            let data = match kind {
                13 => [self.bytes(3), self.words(6)].concat(),
                16 => {
                    let name = [&b"h3"[..], b"h", b"\x01a", b"a\xff", b"http/1.1", b""][self.below(6)];
                    [&[0, 9, name.len() as u8][..], name, &self.bytes(3)].concat()
                }
                43 => [self.bytes(2), self.words(4)].concat(),
                57 => self.params(),
                _ => self.bytes(6),
            };
            e.push((kind, data));
        }
        if self.one_in(40) {
            e.extend((0..150).map(|_| (self.word(), vec![])));
        }
        for i in (1..e.len()).rev() {
            e.swap(i, self.below(i + 1));
        }
        for x in &mut e {
            if self.one_in(12) {
                self.spoil(&mut x.1);
            }
        }
        e
    }
}

/// ciphers, extensions, legacy version, QUIC
type Case = (Vec<u8>, Vec<u8>, u16, bool);

/// What random hellos never hold.
fn edges() -> Vec<Case> {
    let mut out = Vec::new();
    let mut add = |ciphers: Vec<u8>, e: &[(u16, Vec<u8>)], quic| out.push((ciphers, block(e), 0x0303, quic));
    // every pair of ends of an ALPN name
    for ends in 0..=0xffffu16 {
        let [a, b] = ends.to_be_bytes();
        add(vec![0x13, 1], &[(16, vec![0, 3, 2, a, b])], false);
    }
    // around the two digits of a count, and around the most bytes that are read
    for n in [98, 99, 100, 101, 250, 1364, 1365, 1366, 16_000] {
        let many: Vec<u16> = (0..n).map(|i| (i * 40503 % 65536) as u16).collect();
        let exts: Vec<_> = many.iter().map(|&t| (t, vec![])).collect();
        add(u16s(&many), &exts, false);
        let p: Vec<_> = (0..n.min(8000) as u64).map(|i| (64 + 7 * i, vec![])).collect();
        add(u16s(&many), &[(57, params(&p))], true);
    }
    // GREASE and its neighbours, up to the largest QUIC number
    for bit in 5..62 {
        let g = (1u64 << bit) / 31 * 31 + 27;
        for id in [g - 1, g, g + 1, g + 30] {
            add(vec![0x13, 1], &[(57, params(&[(1, vec![7]), (id.min((1 << 62) - 1), vec![])]))], true);
        }
    }
    out
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() { "-".into() } else { b.iter().map(|b| format!("{b:02x}")).collect() }
}

#[test]
fn the_same_as_cfms_lua() {
    if std::env::var("CFM_FP_LUA").is_err() {
        eprintln!("not run: CFM_FP_LUA is unset (make test-rust sets it)");
        return;
    }
    let n = std::env::var("CFM_FP_N").map_or(20_000, |n| n.parse().unwrap());
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let mut hellos: Vec<Case> = (0..n)
        .map(|_| {
            let mut ciphers = if g.one_in(3) { g.words(20) } else { chrome_ciphers() };
            if g.one_in(15) {
                g.spoil(&mut ciphers);
            }
            let mut exts = block(&g.extensions());
            if g.one_in(10) {
                g.spoil(&mut exts);
            }
            (ciphers, exts, [0x0303, 0x0301, 2, g.word()][g.below(4)], g.one_in(2))
        })
        .collect();
    hellos.extend(edges());
    let asked: String =
        hellos.iter().map(|(c, e, l, q)| format!("{} {} {l} {}\n", hex(c), hex(e), u8::from(*q))).collect();

    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/twin.lua");
    let mut lua = Command::new("luajit")
        .args([script, concat!(env!("CARGO_MANIFEST_DIR"), "/tests")])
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
    assert_eq!(out.lines().count(), hellos.len());

    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let (mut some, mut quic, mut resumed) = (0, 0, 0);
    for ((ciphers, extensions, legacy_version, q), lua) in hellos.iter().zip(out.lines()) {
        let hello = Hello { ciphers, extensions, legacy_version: *legacy_version, sslv2: false, quic: *q };
        let ours = match compute(&hello, &sha256) {
            None => "- - -".into(),
            Some(f) => {
                some += 1;
                quic += usize::from(f.qtp.is_some());
                resumed += usize::from(f.ja4 != f.ja4n);
                format!("{} {} {}", text(&f.ja4), text(&f.ja4n), f.qtp.map_or("-".into(), |q| text(&q)))
            }
        };
        assert_eq!(ours, lua, "ciphers {} extensions {} legacy {legacy_version:#x} quic {q}", hex(ciphers), hex(extensions));
    }
    println!("{} hellos: {some} with a fingerprint, {quic} with a qtp, {resumed} where ja4n is not ja4", hellos.len());
    // a test that compared little is not a pass
    assert!(some > n / 2 && some < hellos.len() && quic > n / 20 && resumed > n / 20);
}
