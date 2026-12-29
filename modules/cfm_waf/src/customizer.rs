//! Rule 10045, `detect_cve_yootheme_customizer` of CFM's Lua: a change of YOOtheme Pro's
//! customizer that names a function to call, or that a guest sends, and the page that gives a
//! guest its token. What is read, and why so, is at that function, in CFM's
//! `edge-native/0013-waf-cve-rules`.

use std::borrow::Cow;

use memchr::memmem;

use crate::checks::Said;
use crate::fields::From;
use crate::req::{has, Req};
use crate::tf::{json_unescape_ascii, lua_base64, lua_space};

/// PHP stops at 512.
const MAX_DEPTH: usize = 600;
/// Strings that hold JSON, one in the other.
const MAX_LEVELS: usize = 16;
/// What a byte of JSON costs: a value for each two at the worst.
const WORK: usize = 12;
/// And a byte of a string that is read as JSON again: the values were paid for, since those
/// of all levels together are no more than the first text holds.
const AGAIN: usize = 2;

/// What a name is, as far as the rule asks.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    Name,
    Directives,
    Config,
    Path,
    /// one not known, which may be `name` or `directives`
    Any,
    Other,
}

impl Key {
    fn of(s: &[u8]) -> Key {
        match s {
            b"name" => Key::Name,
            b"directives" => Key::Directives,
            b"config" => Key::Config,
            b"path" => Key::Path,
            _ => Key::Other,
        }
    }
}

/// The last three parts of a value's place.
type Place = [Key; 3];

enum Value<'a> {
    /// a string or a literal
    Text(Cow<'a, [u8]>),
    All { of: Vec<(Key, Value<'a>)>, object: bool },
}

/// CFM's small JSON reader: what it read up to a cut or an error.
struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    /// The next byte that is no blank, `,` or `:`.
    fn next(&mut self) -> Option<u8> {
        let rest = self.s.get(self.i..)?;
        let n = rest.iter().position(|c| !b" \t\r\n,:".contains(c))?;
        self.i += n;
        Some(rest[n])
    }

    /// Behind the opening quote.
    fn string(&mut self) -> Cow<'a, [u8]> {
        let mut out = Vec::new();
        loop {
            let rest = self.s.get(self.i..).unwrap_or(b"");
            let Some(n) = memchr::memchr2(b'"', b'\\', rest) else {
                self.i = self.s.len();
                return join(out, rest);
            };
            let j = self.i + n;
            if self.s[j] == b'"' {
                self.i = j + 1;
                return join(out, &rest[..n]);
            }
            out.extend_from_slice(&rest[..n]);
            self.i = j + 2;
            match self.s.get(j + 1) {
                Some(b'u') => {
                    let hex = |h: &[u8]| h.iter().try_fold(0, |n, &c| Some(n << 4 | char::from(c).to_digit(16)?));
                    let c = self.s.get(j + 2..j + 6).and_then(hex);
                    out.push(c.and_then(|c| u8::try_from(c).ok()).filter(u8::is_ascii).unwrap_or(b'?'));
                    self.i = j + 6;
                }
                Some(&c) => out.push(match c {
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    c => c,
                }),
                None => {}
            }
        }
    }

    /// Without one, no more is read.
    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        let c = self.next().filter(|_| depth <= MAX_DEPTH);
        let open = match c {
            Some(b'"') => {
                self.i += 1;
                return Some(Value::Text(self.string()));
            }
            Some(c @ (b'{' | b'[')) => c,
            Some(_) => {
                let rest = &self.s[self.i..];
                let n = rest.iter().take_while(|&&c| !lua_space(c) && !b",:\"[]{}".contains(&c)).count();
                self.i = if n > 0 { self.i + n } else { self.s.len() };
                return (n > 0).then(|| Value::Text(Cow::Borrowed(&rest[..n])));
            }
            None => {
                self.i = self.s.len();
                return None;
            }
        };
        let object = open == b'{';
        let mut of = Vec::new();
        self.i += 1;
        while let Some(c) = self.next() {
            if matches!(c, b'}' | b']') {
                self.i += 1;
                return Some(Value::All { of, object });
            }
            let mut key = Key::Other;
            if object {
                if c != b'"' {
                    break;
                }
                self.i += 1;
                key = Key::of(&self.string());
            }
            match self.value(depth + 1) {
                Some(v) => of.push((key, v)),
                None => break,
            }
        }
        self.i = self.s.len();
        Some(Value::All { of, object })
    }
}

fn join<'a>(mut out: Vec<u8>, rest: &'a [u8]) -> Cow<'a, [u8]> {
    if out.is_empty() {
        return Cow::Borrowed(rest);
    }
    out.extend_from_slice(rest);
    Cow::Owned(out)
}

/// JSON given as a string, to be read in its place.
struct More {
    text: Vec<u8>,
    place: Place,
    level: usize,
}

/// `call` as the `name` of an entry of `directives`.
fn calls(v: Value, place: Place, level: usize, more: &mut Vec<More>) -> bool {
    let [up2, up1, key] = place;
    match v {
        Value::Text(t) if *t == *b"call" => {
            matches!(key, Key::Name | Key::Any) && matches!(up2, Key::Directives | Key::Any)
        }
        Value::Text(t) => {
            if matches!(t.iter().find(|c| !b" \t\r\n".contains(c)), Some(b'[' | b'{' | b'"')) {
                more.push(More { text: t.into_owned(), place, level: level + 1 });
            }
            false
        }
        Value::All { of, .. } => of.into_iter().any(|(k, v)| calls(v, [up1, key, k], level, more)),
    }
}

/// The last three parts of a change's path, as the theme joins and splits it.
fn place(of: &[(Key, Value)], object: bool) -> Place {
    if object {
        return [Key::Any; 3];
    }
    let mut at = [Key::Other; 3];
    let mut add = |k| at = [at[1], at[2], k];
    for (_, part) in of {
        match part {
            Value::Text(t) if !number(t) => t.split(|&c| c == b'.').for_each(|w| add(Key::of(w))),
            _ => add(Key::Other),
        }
    }
    at
}

fn number(s: &[u8]) -> bool {
    let s = s.strip_prefix(b"-").unwrap_or(s);
    s.first().is_some_and(u8::is_ascii_digit) && s.iter().all(|c| c.is_ascii_digit() || b".eE+-".contains(c))
}

fn names_call(r: &Req, raw: &[u8]) -> bool {
    if !has(raw, "call") && !raw.contains(&b'\\') || !r.pay(WORK * raw.len()) {
        return false;
    }
    let Some(Value::All { of, .. }) = (Reader { s: raw, i: 0 }).value(1) else {
        return false;
    };
    let mut more = Vec::new();
    for (k, v) in of {
        let changes = match v {
            Value::All { of, .. } if k == Key::Config => of,
            v => {
                if calls(v, [Key::Other, Key::Other, k], 0, &mut more) {
                    return true;
                }
                continue;
            }
        };
        for (_, change) in changes {
            let Value::All { of, .. } = change else { continue };
            let mut at = [Key::Other; 3];
            for (k, v) in &of {
                if let (Key::Path, Value::All { of, object }) = (k, v) {
                    at = place(of, *object);
                }
            }
            if of.into_iter().any(|(k, v)| k != Key::Path && calls(v, at, 0, &mut more)) {
                return true;
            }
        }
    }
    while let Some(m) = more.pop() {
        if m.level > MAX_LEVELS {
            return true;
        }
        if !r.pay(AGAIN * m.text.len()) {
            return false;
        }
        let v = (Reader { s: &m.text, i: 0 }).value(1);
        if v.is_some_and(|v| calls(v, m.place, m.level, &mut more)) {
            return true;
        }
    }
    false
}

/// What Joomla's BASE64 filter leaves of a value, decoded as PHP does.
fn joomla_base64(v: &[u8]) -> Option<Vec<u8>> {
    let mut b: Vec<u8> = v.iter().copied().filter(|&c| digit(c)).collect();
    if b.len() % 4 == 1 {
        b.pop();
    }
    lua_base64(&b, false)
}

fn digit(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'/'
}

/// What Joomla's CMD filter leaves of a value.
fn cmd(v: &[u8]) -> Vec<u8> {
    let left = v.iter().copied().filter(|&c| c.is_ascii_alphanumeric() || b"_.-".contains(&c));
    left.skip_while(|&c| c == b'.').collect()
}

/// A token of the customizer that says user 0.
fn guest(v: &[u8]) -> bool {
    let v = cmd(v);
    let mut parts = v.split(|&c| c == b'_');
    let mut is = |of: fn(&u8) -> bool| parts.next().is_some_and(|p| !p.is_empty() && p.iter().all(of));
    is(u8::is_ascii_alphanumeric) && is(|&c| c == b'0') && is(u8::is_ascii_hexdigit) && parts.next().is_none()
}

/// The customizer as an administrator opens it.
fn admin_page(r: &Req, com_ajax: impl Fn() -> bool) -> bool {
    let path = [r.path(), b"/"].concat();
    let under = |dir: &str| {
        let at = memmem::find(&path, dir.as_bytes());
        at.is_some_and(|at| !has(&path[..=at], ".php/"))
    };
    if under("/administrator/") {
        return has(&r.header("accept").to_ascii_lowercase(), "text/html") || session_cookie(r.cookie());
    }
    under("/wp-admin/") && !com_ajax()
}

/// A cookie named by 32 hex digits, as Joomla names a session's.
fn session_cookie(c: &[u8]) -> bool {
    c.split_inclusive(|c| !c.is_ascii_hexdigit()).any(|w| w.len() == 33 && w[32] == b'=')
}

/// Behind the `&` of `get_norm_ab`: a field `p`.
fn names_p(all: &[u8]) -> bool {
    memchr::memchr_iter(b'&', all).any(|i| {
        let v = &all[i + 1..];
        v[v.iter().take_while(|&&c| c == b' ' || c == b'+').count()..].starts_with(b"p=")
    })
}

pub fn customizer(r: &Req) -> Option<Said> {
    let posted = |name| r.field(name).filter(|f| f.0 == From::Body);
    if r.is_post() && r.may_have("customizer", false) {
        let mut php = false;
        for (_, v) in posted("customizer") {
            let d = if r.pay(4 * v.len()) { joomla_base64(&v) } else { None };
            let Some(d) = d.filter(|d| d.iter().find(|c| !b" \t\r\n".contains(c)) == Some(&b'{')) else {
                continue;
            };
            if names_call(r, &d) {
                return Some(Said::tag("CALL"));
            }
            let d = json_unescape_ascii(&d);
            php = php || memmem::find_iter(&d, b"PD9waHA").any(|i| i > 0 && !digit(d[i - 1]));
        }
        if php {
            return Some(Said::tag("PHP"));
        }
        if posted("customizer_session").any(|(_, v)| guest(&v)) {
            return Some(Said::tag("GUEST_TOKEN"));
        }
    }
    let in_query = has(r.query(), "p=") || has(r.query(), "%70");
    let in_body = r.posted_body() && (has(r.all(), "customizer") || names_p(r.all()));
    if !in_query && !in_body {
        return None;
    }
    let sent = |name| r.field(name).filter(|f| in_body || f.0 == From::Query);
    let page = sent("p").any(|(_, v)| cmd(&v) == b"customizer");
    let com_ajax = || sent("option").any(|(_, v)| cmd(&v).eq_ignore_ascii_case(b"com_ajax"));
    let token = page && !admin_page(r, com_ajax) && !has(r.cookie(), "joomla_user_state=logged_in");
    token.then(|| Said::tag("TOKEN"))
}
