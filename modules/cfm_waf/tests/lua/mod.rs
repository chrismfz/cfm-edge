//! What the tests that ask CFM's Lua share.
use std::io::Write;
use std::process::{Command, Stdio};

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

/// Values made of what is looked for: random bytes almost never hold two of
/// them in a row.
pub struct Gen(pub u64);

impl Gen {
    pub fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }

    pub fn of<'a>(&mut self, words: &[&'a [u8]]) -> &'a [u8] {
        words[self.next(words.len())]
    }
}

/// What CFM's Lua answers, a line for each `(function, value)`; `None` without
/// `CFM_WAF_LUA=<a checkout of chrismfz/cfm>` (`make test-rust` sets it). Set,
/// a missing `luajit` or checkout FAILS the test, it never skips.
pub fn ask(asked: &[(&str, Vec<u8>)]) -> Option<Vec<String>> {
    let cfm = std::env::var("CFM_WAF_LUA").ok()?;
    let input: String = asked
        .iter()
        .map(|(f, v)| format!("{f}\t{}\n", hex(v)))
        .collect();
    let mut child = Command::new("luajit")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/lua_twins.lua"))
        .arg(&cfm)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("CFM_WAF_LUA is set but `luajit` does not run");
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(out.status.success(), "lua_twins.lua failed on {cfm}");
    let answers: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(answers.len(), asked.len());
    Some(answers)
}
