//! `detect_shell_write_exec` (rule 331): a shell command that writes a file PHP or the web
//! server would run, or backdates one. The twin of the Lua's `SHW` table, limit by limit:
//! a command is read for 4 KB, 32 words and 256 special bytes, 64 of them a verb.

use memchr::memmem;

use crate::tf::lua_space;

const VERBS: [&str; 16] = [
    "wget", "curl", "touch", "tee", "echo", "printf", "cat", "base64", "xxd", "perl", "python", "python3", "php", "openssl",
    "gzip", "gunzip",
];
pub const NAMES: [&str; 5] = [".ph", ".inc", ".htaccess", ".user.ini", "touch"];
const PREFIX: [&str; 9] = ["sudo", "nohup", "env", "exec", "command", "busybox", "nice", "time", "xargs"];
const WINDOW: usize = 4096;
const MAX_WORDS: usize = 32;
const MAX_STEPS: usize = 256;
const MAX_PARSES: usize = 64;

/// Bytes that open a command.
fn sep(c: u8) -> bool {
    b"=;|&`\n\r".contains(&c)
}

fn blank(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | 0x0b | 0x0c | b'+')
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_./:,@%-".contains(&c)
}

/// The byte in front of `k`, if there is one.
fn before(t: &[u8], k: usize) -> Option<u8> {
    k.checked_sub(1).map(|i| t[i])
}

/// `SHW.back`: from `k` back over the bytes that are `of`, `cap` of them at most.
fn back(t: &[u8], k: usize, of: impl Fn(u8) -> bool, cap: usize) -> usize {
    let stop = k.saturating_sub(cap);
    t[stop..k].iter().rposition(|&c| !of(c)).map_or(stop, |n| stop + n + 1)
}

/// `SHW.at_command`: what opened the command whose word starts at `at`: 0 the start of
/// the text, a separator, `(` of a `$(`, or a quote. `k` is where what is left to read
/// back over ends (the Lua's `k` is its last byte, counted from 1: the same number).
fn at_command(t: &[u8], at: usize) -> Option<u8> {
    let (mut k, mut hops) = (at, 0);
    if before(t, k) == Some(b'/') {
        if !t[..k].ends_with(b"bin/") {
            return None;
        }
        k = back(t, k, |c| c.is_ascii_alphanumeric() || b"_./-".contains(&c), 32);
    }
    loop {
        let Some(b) = before(t, k) else {
            return Some(0);
        };
        let escaped = matches!(b, b'n' | b'r' | b't') && before(t, k - 1) == Some(b'\\');
        if blank(b) {
            k = back(t, k, blank, 64);
            if before(t, k).is_some_and(blank) {
                return None;
            }
        } else if sep(b) {
            return Some(b);
        } else if escaped {
            if b != b't' {
                return Some(b'\n');
            }
            k -= 2;
        } else if b == b'(' {
            return (before(t, k - 1) == Some(b'$')).then_some(b);
        } else if b == b'"' || b == b'\'' {
            let j = back(t, k - 1, blank, 64);
            let v = &t[..j];
            if b == b'"' && matches!(v.last(), Some(b':' | b'[' | b',')) {
                return Some(b);
            }
            // sh -c "…"
            let option = v.strip_suffix(b"-c").is_some_and(|v| v.last().is_none_or(|&c| blank(c)));
            return option.then_some(b);
        } else if word(b) && hops < 3 {
            let end = k;
            k = back(t, k, word, 64);
            if PREFIX.iter().any(|p| p.as_bytes() == &t[k..end]) {
                hops += 1;
            } else if before(t, k) == Some(b'=') {
                // NAME=value, behind a blank or a separator but `&`: no field of a form
                let name = k - 1;
                k = back(t, name, |c| c.is_ascii_alphanumeric() || c == b'_', 32);
                let opens = before(t, k).is_some_and(|c| c != b'&' && (blank(c) || sep(c)));
                if k == name || !opens {
                    return None;
                }
                hops += 1;
            } else {
                return None;
            }
        } else {
            return None;
        }
    }
}

#[derive(Default)]
struct Command {
    words: Vec<Vec<u8>>,
    /// where its `>` and `>>` go
    targets: Vec<Vec<u8>>,
    word: Option<Vec<u8>>,
    to_target: bool,
}

impl Command {
    fn add(&mut self, v: &[u8]) {
        self.word.get_or_insert_default().extend(v);
    }

    fn flush(&mut self) {
        if let Some(w) = self.word.take() {
            match std::mem::take(&mut self.to_target) {
                true => self.targets.push(w),
                false => self.words.push(w),
            }
        }
    }
}

/// `SHW.parse`: the words of the command behind its verb, and where what it read ends.
fn parse(s: &[u8], from: usize) -> (Command, usize) {
    let n = s.len().min(from + 1 + WINDOW);
    let special = |c: u8| lua_space(c) || b"+;|&`'\">\\".contains(&c);
    // one that starts in what is read, wherever its last byte stands
    let to = |from: usize, needle: &[u8]| {
        let end = s.len().min(n + needle.len() - 1);
        memmem::find(s.get(from..end)?, needle).map(|k| from + k)
    };
    let mut c = Command::default();
    let (mut i, mut steps) = (from, 0);
    while i < n && c.words.len() + c.targets.len() < MAX_WORDS && steps < MAX_STEPS {
        steps += 1;
        let Some(j) = s[i..n].iter().position(|&c| special(c)).map(|k| i + k) else {
            c.add(&s[i..n]);
            i = n;
            break;
        };
        if j > i {
            c.add(&s[i..j]);
        }
        let next = s.get(j + 1).copied();
        match s[j] {
            q @ (b'\'' | b'"') => {
                // one that nothing closes, or that a value's own end follows, closes the
                // value the command stands in
                let end = to(j + 1, &[q]).filter(|_| next.is_some_and(|c| !b",}]:&".contains(&c)));
                let Some(k) = end else {
                    i = j;
                    break;
                };
                c.add(&s[j + 1..k]);
                i = k + 1;
            }
            b @ (b'>' | b'&') if b == b'>' || next == Some(b'>') => {
                c.flush();
                c.to_target = true;
                i = j + if b == b'&' { 2 } else { 1 };
                i += usize::from(s.get(i) == Some(&b'>'));
                i += usize::from(matches!(s.get(i), Some(b'|' | b'&')));
            }
            b'\n' | b'\r' | b';' | b'|' | b'&' | b'`' => {
                i = j;
                break;
            }
            b'\\' => match next {
                Some(b'n' | b'r') => {
                    i = j;
                    break;
                }
                Some(b't') => {
                    c.flush();
                    i = j + 2;
                }
                Some(b'"') => {
                    i = j + 2;
                    if let Some(k) = to(i, b"\\\"") {
                        c.add(&s[i..k]);
                        i = k + 2;
                    }
                }
                next => {
                    if let Some(b) = next {
                        c.add(&[b]);
                    }
                    i = j + 2;
                }
            },
            _ => {
                c.flush();
                i = j + 1;
            }
        }
    }
    c.flush();
    (c, i)
}

/// `SHW.is_exec`: whether a word names a file that would be run.
fn is_exec(w: &[u8]) -> bool {
    let w = &w[w.iter().take_while(|c| b"\"'".contains(c)).count()..];
    let w = &w[..w.iter().rposition(|c| !b"\"';,)}]".contains(c)).map_or(0, |n| n + 1)];
    let w = &w[..w.iter().position(|c| b"?#".contains(c)).unwrap_or(w.len())];
    let base = &w[w.iter().rposition(|c| b"/\\".contains(c)).map_or(0, |n| n + 1)..];
    if base == b".htaccess" || base == b".user.ini" || base.ends_with(b".inc") {
        return true;
    }
    let Some(ext) = base.iter().rposition(|&c| c == b'.').map(|n| &base[n + 1..]) else {
        return false;
    };
    matches!(ext, b"pht" | b"phtm" | b"phtml" | b"phar") || ext.strip_prefix(b"php").is_some_and(|v| v.iter().all(u8::is_ascii_digit))
}

/// `^%a+://`, and what follows.
fn behind_scheme(w: &[u8]) -> Option<&[u8]> {
    let n = w.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    w[n..].strip_prefix(b"://").filter(|_| n > 0)
}

/// `SHW.url_exec`: a URL that saves under such a name.
fn url_exec(w: &[u8]) -> bool {
    let Some(v) = behind_scheme(w) else {
        return false;
    };
    let host = v.iter().take_while(|c| !b"/?#".contains(c)).count();
    host > 0 && v.get(host) == Some(&b'/') && !v[host..].iter().any(|c| b"?#".contains(c)) && is_exec(&v[host..])
}

fn backdates(words: &[Vec<u8>]) -> bool {
    for w in words {
        match &w[..] {
            b"--" => return false,
            [b'-', b'-', long @ ..] => {
                if long.starts_with(b"date") || long.starts_with(b"reference") {
                    return true;
                }
            }
            [b'-', short @ ..] if !short.is_empty() => {
                if short.iter().any(|c| b"dtr".contains(c)) {
                    return true;
                }
            }
            _ => return false,
        }
    }
    false
}

/// Whether what wget or curl fetches is kept under a name that would be run.
fn fetches(verb: &str, words: &[Vec<u8>]) -> bool {
    let (mut remote_name, mut had_out) = (false, false);
    for (k, w) in words.iter().enumerate() {
        let next = words.get(k + 1).map(|w| &w[..]);
        let mut out = None;
        // -o, -O (one in lowercase), alone or behind others: up to its last `o`
        let letters = match &w[..] {
            [b'-', v @ ..] => v.iter().take_while(|c| c.is_ascii_alphabetic()).count(),
            _ => 0,
        };
        let joined = || {
            let o = (1..=letters).rev().find(|&i| w[i] == b'o' && i + 1 < w.len())?;
            let any = (1..=o).any(|i| w[i] == b'o' && !lua_space(w[i + 1]));
            any.then(|| &w[o + 1..])
        };
        if let Some(v) = w.strip_prefix(b"--output-document=").or_else(|| w.strip_prefix(b"--output=")) {
            out = Some(v);
        } else if w == b"--output" || w == b"--output-document" {
            out = next;
        } else if w == b"--remote-name" {
            remote_name = true;
        } else if w == b"--spider" || w == b"--delete-after" {
            had_out = true;
        } else if letters > 0 && letters + 1 == w.len() && w.ends_with(b"o") {
            had_out = true;
            match next {
                Some(v) if !v.starts_with(b"-") && behind_scheme(v).is_none() => out = next,
                Some(b"-") => {}
                _ => remote_name = true,
            }
        } else if let Some(v) = joined() {
            out = Some(v);
        }
        had_out |= out.is_some();
        if out.is_some_and(is_exec) {
            return true;
        }
    }
    (remote_name || verb == "wget" && !had_out) && words.iter().any(|w| url_exec(w))
}

fn check(verb: &str, c: &Command) -> Option<&'static str> {
    match verb {
        "touch" => return backdates(&c.words).then_some("TOUCH_BACKDATE"),
        "tee" => {
            let writes = |w: &Vec<u8>| !w.starts_with(b"-") && is_exec(w);
            return c.words.iter().any(writes).then_some("REDIRECT_TO_EXEC");
        }
        "wget" | "curl" if fetches(verb, &c.words) => return Some("FETCH_TO_EXEC"),
        _ => {}
    }
    c.targets.iter().any(|w| is_exec(w)).then_some("REDIRECT_TO_EXEC")
}

/// `SHW.option_next`: whether an option follows, across blanks and JSON's `\t`.
fn option_next(t: &[u8], start: usize) -> bool {
    let mut p = start;
    while p - start < 64 {
        match t.get(p) {
            Some(&c) if blank(c) => p += 1,
            Some(b'\\') if t.get(p + 1) == Some(&b't') => p += 2,
            _ => break,
        }
    }
    let quoted = matches!(t.get(p), Some(b'"' | b'\''));
    p > start && t.get(p + usize::from(quoted)) == Some(&b'-')
}

/// `SHW.scan`: one verb's commands.
fn scan(t: &[u8], verb: &str) -> Option<&'static str> {
    let mut parses = 0;
    // up to where the last command was read; the next `>`
    let mut done = None;
    let mut redirect = Some(0);
    for at in memmem::find_iter(t, verb.as_bytes()) {
        let from = at + verb.len();
        let lead = |c: u8| b"\"'(/".contains(&c) || sep(c) || blank(c) || c.is_ascii_lowercase();
        if done.is_some_and(|d| at <= d)
            || t.get(from).is_some_and(u8::is_ascii_alphanumeric)
            || !before(t, at).is_none_or(lead)
        {
            continue;
        }
        let Some(opened) = at_command(t, at) else {
            continue;
        };
        let go = match verb {
            "tee" => opened == b'|',
            "touch" => option_next(t, from),
            "wget" | "curl" => true,
            _ => {
                if redirect.is_some_and(|r| r < from) {
                    redirect = memchr::memchr(b'>', &t[from..]).map(|n| from + n);
                }
                redirect.is_some_and(|r| r <= from + WINDOW)
            }
        };
        if !go {
            continue;
        }
        let (c, stop) = parse(t, from);
        if let Some(tag) = check(verb, &c) {
            return Some(tag);
        }
        done = Some(stop);
        parses += 1;
        if parses == MAX_PARSES {
            return None;
        }
    }
    None
}

/// The kind of write, of the query and the body.
pub fn write_exec(s: &[u8]) -> Option<&'static str> {
    let has = |n: &str| memmem::find(s, n.as_bytes()).is_some();
    let any_exec = NAMES[..4].iter().any(|n| has(n));
    if !any_exec && !has("touch") {
        return None;
    }
    let redirects = any_exec && has(">");
    let wanted = |v: &&&str| match **v {
        "touch" => true,
        "wget" | "curl" | "tee" => any_exec,
        _ => redirects,
    };
    VERBS.iter().filter(wanted).find_map(|v| scan(s, v))
}
