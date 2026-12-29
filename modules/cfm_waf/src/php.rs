//! Whether bytes hold a PHP opener that reads as code: rule 402's checks, twins
//! of `has_php_short_echo` (without `open_tag`), and of `php_open_tag_loose` and
//! the `<script language=php` next to it, and rule 415's, twins of
//! `has_php_short_echo` with `open_tag`, and of `bf415_binary_magic` and
//! `bf415_shell_like` around it, in CFM's `cfm_waf_detectors.lua`.
//! What each construct is there for is said there: CFM has it in
//! `edge-native/0012-waf-body-rules` since that Lua went (2026-12-29), and
//! `tests/checks.rs` runs the frozen copy beside this.
//!
//! Every value is lowercased by the rule before it gets here, as in the Lua.

use std::cell::OnceCell;

/// PHP's whitespace, but for \v and \f.
fn blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Lua's `%s`.
pub(crate) fn space(b: u8) -> bool {
    blank(b) || matches!(b, 0x0b | 0x0c)
}

/// Lua's `[%a_]`.
pub(crate) fn alpha(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

/// Lua's `[%w_]`.
pub(crate) fn word(b: u8) -> bool {
    alpha(b) || b.is_ascii_digit()
}

/// Where the bytes from `i` on that are `f` end.
pub(crate) fn run(s: &[u8], i: usize, f: impl Fn(u8) -> bool) -> usize {
    i + s[i..].iter().take_while(|&&b| f(b)).count()
}

/// `s` from the first `needle` at `i` or after it.
fn next(s: &[u8], needle: &[u8], i: usize) -> Option<usize> {
    let at = s[i..].windows(needle.len()).position(|w| w == needle)?;
    Some(i + at)
}

const WORDS: [&[u8]; 12] = [
    b"echo",
    b"print",
    b"new",
    b"eval",
    b"include",
    b"include_once",
    b"require",
    b"require_once",
    b"exit",
    b"die",
    b"clone",
    b"throw",
];
const CASTS: [&[u8]; 12] = [
    b"int", b"integer", b"string", b"bool", b"boolean", b"float", b"double", b"real", b"array",
    b"object", b"binary", b"unset",
];
/// What a `<?` glued to it opens in under three letters.
const CONTROL: [&[u8]; 5] = [b"if", b"for", b"while", b"foreach", b"switch"];
/// Operands read before an expression counts as code.
const STEPS: usize = 24;

/// No such place.
const NONE: u32 = u32::MAX;
/// Not looked at yet.
const NEW: u32 = u32::MAX - 1;
/// Code, whatever comes next.
const CODE: u32 = u32::MAX - 2;

/// A string with what is asked of it again and again: from each place, where
/// the next thing of a kind stands. Each is worked out once, when first asked,
/// so a string costs what it is long whatever is in it.
struct Php<'a> {
    s: &'a [u8],
    /// `*/`
    closes: OnceCell<Vec<u32>>,
    /// what ends a `//` or `#` comment: CR, LF or `?>`
    ends: OnceCell<Vec<u32>>,
    /// the `'` and the `"` that ends a string
    quotes: [OnceCell<Vec<u32>>; 2],
    /// what `"…"` puts a value in for
    vars: OnceCell<Vec<u32>>,
    /// `skip`'s answers, without `lead` and with it
    skips: [Vec<u32>; 2],
    /// `after`'s answers
    behind: Vec<u32>,
    /// the expressions read already, none of them code: at the start of one and
    /// behind an operator
    read: [Vec<bool>; 2],
    /// `<?` counts too, and a name that starts with `_` is a call like others
    open_tag: bool,
    /// where a `<?` led to that is none, and where the statement behind it
    /// starts: with blanks or a comment between, and glued to the tag
    opened: [Vec<bool>; 2],
    started: [Vec<bool>; 2],
}

/// From each place, the next one where `f` holds.
fn table(n: usize, f: impl Fn(usize) -> bool) -> Vec<u32> {
    let mut t = vec![NONE; n + 1];
    for p in (0..n).rev() {
        t[p] = if f(p) { p as u32 } else { t[p + 1] };
    }
    t
}

fn at(t: &[u32], i: usize) -> Option<usize> {
    t.get(i).filter(|&&p| p != NONE).map(|&p| p as usize)
}

impl<'a> Php<'a> {
    fn new(s: &'a [u8], open_tag: bool) -> Self {
        let n = s.len() + 1;
        let o = if open_tag { n } else { 0 };
        Php {
            s,
            closes: OnceCell::new(),
            ends: OnceCell::new(),
            quotes: [OnceCell::new(), OnceCell::new()],
            vars: OnceCell::new(),
            skips: [vec![NEW; n], vec![NEW; n]],
            behind: vec![NEW; n],
            read: [vec![false; n], vec![false; n]],
            open_tag,
            opened: [vec![false; o], vec![false; o]],
            started: [vec![false; o], vec![false; o]],
        }
    }

    fn is(&self, i: usize, what: &[u8]) -> bool {
        self.s.get(i..).is_some_and(|r| r.starts_with(what))
    }

    /// Past whitespace and comments from `i`; with `lead`, where an operand is
    /// to come, past `@` and `\` too, and `#[` is an attribute there. `None`
    /// when a comment runs to the end.
    fn skip(&mut self, mut i: usize, lead: bool) -> Option<usize> {
        let s = self.s;
        let mut landed = Vec::new();
        let to = loop {
            let known = self.skips[usize::from(lead)][i];
            if known != NEW {
                break known;
            }
            landed.push(i);
            i = run(s, i, |b| blank(b) || lead && matches!(b, b'@' | b'\\'));
            let end = if self.is(i, b"/*") {
                let t = self
                    .closes
                    .get_or_init(|| table(s.len(), |p| s[p..].starts_with(b"*/")));
                at(t, i + 2).map(|e| e + 2)
            } else if self.is(i, b"//") || self.is(i, b"#") && !(lead && self.is(i, b"#[")) {
                let t = self.ends.get_or_init(|| {
                    table(s.len(), |p| {
                        matches!(s[p], b'\r' | b'\n') || s[p..].starts_with(b"?>")
                    })
                });
                // `?>` ends the comment and the tag
                at(t, i + 1).map(|e| e + usize::from(s[e] != b'?'))
            } else {
                break i as u32;
            };
            match end {
                Some(e) => i = e,
                None => break NONE,
            }
        };
        for p in landed {
            self.skips[usize::from(lead)][p] = to;
        }
        (to != NONE).then_some(to as usize)
    }

    /// The closing quote of the string that opens at `i`.
    fn string_end(&self, i: usize) -> Option<usize> {
        let q = self.s[i];
        let t = self.quotes[usize::from(q == b'"')].get_or_init(|| {
            let n = self.s.len();
            let mut t = vec![NONE; n + 2];
            for p in (0..n).rev() {
                t[p] = match self.s[p] {
                    b if b == q => p as u32,
                    b'\\' => t[p + 2],
                    _ => t[p + 1],
                };
            }
            t
        });
        at(t, i + 1)
    }

    /// Whether `"…"` from `from` to its end at `to` puts a value in.
    fn interpolates(&self, from: usize, to: usize) -> bool {
        let s = self.s;
        let t = self.vars.get_or_init(|| {
            table(s.len(), |p| match s[p] {
                b'$' => s.get(p + 1).is_some_and(|&b| alpha(b) || b == b'{'),
                b'{' => s.get(p + 1) == Some(&b'$'),
                _ => false,
            })
        });
        at(t, from).is_some_and(|p| p + 2 <= to)
    }

    fn heredoc(&self, i: usize) -> bool {
        if !self.is(i, b"<<<") {
            return false;
        }
        let mut p = run(self.s, i + 3, |b| matches!(b, b' ' | b'\t'));
        p += usize::from(matches!(self.s.get(p), Some(b'\'' | b'"')));
        self.s.get(p).is_some_and(|&b| alpha(b))
    }

    /// `(int)`, …: where it ends.
    fn cast(&self, i: usize) -> Option<usize> {
        let tab = |b| matches!(b, b' ' | b'\t');
        let from = run(self.s, i + 1, tab);
        let to = run(self.s, from, |b| b.is_ascii_alphabetic());
        let end = run(self.s, to, tab);
        (self.is(end, b")") && CASTS.contains(&&self.s[from..to])).then_some(end + 1)
    }

    /// What stands behind an operand that ends at `end`: where the next one is
    /// to come, `CODE`, or `NONE` when the expression ends there.
    fn after(&mut self, end: usize) -> u32 {
        let mut landed = Vec::new();
        let mut j = self.skip(end, false);
        let to = loop {
            // closing brackets, then a binary operator
            match j {
                Some(k) if self.behind[k] != NEW => break self.behind[k],
                Some(k) => {
                    landed.push(k);
                    if self.is(k, b")") || self.is(k, b"]") {
                        j = self.skip(k + 1, false);
                    } else {
                        break self.operator(k);
                    }
                }
                None => break NONE,
            }
        };
        for p in landed {
            self.behind[p] = to;
        }
        to
    }

    fn operator(&mut self, j: usize) -> u32 {
        let s = self.s;
        let answer = |yes| if yes { CODE } else { NONE };
        match s.get(j) {
            None => NONE,
            Some(b'(') => CODE,           // calls the operand
            Some(b'[') => (j + 1) as u32, // an index is read into
            Some(&b) if alpha(b) => {
                let e = run(s, j, word);
                match &s[j..e] {
                    b"and" | b"or" | b"xor" => e as u32,
                    _ => NONE,
                }
            }
            _ => {
                let op = |b| b"?:.%+-*/|&^<>=,!~;".contains(&b);
                let mut o = run(&s[..s.len().min(j + 3)], j, op);
                if o == j || next(&s[..o], b"?>", j).is_some() {
                    return NONE; // `?>`: the tag ends
                }
                // a comment or a heredoc it ran into
                let cut = |&p: &usize| [&b"/*"[..], b"//", b"<<<"].iter().any(|w| self.is(p, w));
                if let Some(p) = (j..o).find(cut) {
                    o = p;
                }
                if o == j {
                    return answer(self.heredoc(j));
                }
                if let Some(at) = s[j..o].iter().position(|&b| b == b';') {
                    // a statement starts: anything but the tag's end
                    let to = self.skip(j + at + 1, true);
                    return answer(to.is_some_and(|r| r < s.len() && !self.is(r, b"?>")));
                }
                o as u32
            }
        }
    }

    /// Whether what follows `<?=`, from `i` on, is code.
    fn code(&mut self, mut i: usize) -> bool {
        let s = self.s;
        // past an operator, only what is code by itself counts
        let mut chained = false;
        for _ in 0..STEPS {
            i = match self.skip(i, true) {
                Some(i) if i < s.len() => i,
                _ => return false,
            };
            if std::mem::replace(&mut self.read[usize::from(chained)][i], true) {
                return false;
            }
            // where an operand ends
            let end = match s[i] {
                b'$' | b'`' | b'#' => return true, // `#`: an attribute
                b'!' | b'~' | b'-' | b'+' => {
                    i = run(s, i, |b| matches!(b, b'!' | b'~' | b'-' | b'+'));
                    chained = true;
                    continue;
                }
                b'<' => return self.heredoc(i),
                b'(' | b'[' | b'\'' | b'"' if !chained => return true,
                // a cast, or read into the group
                b'(' => {
                    i = self.cast(i).unwrap_or(i + 1);
                    continue;
                }
                b'[' => {
                    i += 1;
                    continue;
                }
                q @ (b'\'' | b'"') => {
                    let Some(e) = self.string_end(i) else {
                        return false;
                    };
                    if q == b'"' && self.interpolates(i + 1, e) {
                        return true;
                    }
                    e + 1
                }
                b if b.is_ascii_digit()
                    || b == b'.' && s.get(i + 1).is_some_and(u8::is_ascii_digit) =>
                {
                    run(s, i + 1, |b| word(b) || b == b'.')
                }
                b if alpha(b) => {
                    let e = run(s, i, |b| word(b) || b == b'\\');
                    if WORDS.contains(&&s[i..e]) {
                        return true;
                    }
                    let Some(k) = self.skip(e, false) else {
                        return false;
                    };
                    if self.is(k, b"(") {
                        if self.open_tag || b != b'_' {
                            return true;
                        }
                        // gettext's `_(…)`: read its arguments
                        i = k + 1;
                        chained = true;
                        continue;
                    }
                    if self.is(k, b"::") && s.get(k + 2).is_some_and(|&b| alpha(b) || b == b'$') {
                        return true;
                    }
                    e
                }
                _ => return false,
            };
            i = match self.after(end) {
                CODE => return true,
                NONE => return false,
                o => o as usize,
            };
            chained = true;
        }
        true
    }

    /// Whether what follows `<?` (no `<?=`), from `i` on, is a statement: a
    /// variable, a construct or a call. Two bytes are soon there by chance, so
    /// what is glued to them has to be longer.
    fn statement(&mut self, i: usize) -> bool {
        let s = self.s;
        let glued = !s.get(i).is_some_and(|&b| blank(b));
        let Some(i) = self.skip(i, true).filter(|&i| i < s.len()) else {
            return false;
        };
        if std::mem::replace(&mut self.opened[usize::from(glued)][i], true) {
            return false;
        }
        // empty statements, a block
        let mut j = run(s, i, |b| matches!(b, b';' | b'{' | b'}'));
        if j > i {
            match self.skip(j, true) {
                Some(k) if k < s.len() => j = k,
                _ => return false,
            }
        }
        if std::mem::replace(&mut self.started[usize::from(glued)][j], true) {
            return false;
        }
        if s[j] == b'$' {
            let b = |k: usize| s.get(j + k).copied();
            return if glued {
                b(1).is_some_and(alpha)
                    && b(2).is_some_and(|b| word(b) || matches!(b, b'=' | b';' | b'[' | b'-'))
            } else {
                b(1).is_some_and(|b| alpha(b) || b == b'$' || b >= 0x80)
            };
        }
        if !alpha(s[j]) {
            return false;
        }
        let e = run(s, j, word);
        let name = &s[j..e];
        if WORDS.contains(&name) {
            return true;
        }
        if glued && name.len() < 3 && !CONTROL.contains(&name) {
            return false;
        }
        self.skip(e, false).is_some_and(|k| self.is(k, b"("))
    }
}

/// A `<?=` with a PHP expression behind it.
pub fn short_echo(s: &[u8]) -> bool {
    opener(s, false)
}

/// That, or a `<?` with a PHP statement behind it.
pub fn short_tag(s: &[u8]) -> bool {
    opener(s, true)
}

fn opener(s: &[u8], open_tag: bool) -> bool {
    let what: &[u8] = if open_tag { b"<?" } else { b"<?=" };
    let mut from = next(s, what, 0);
    let mut php = None;
    while let Some(k) = from {
        let php = php.get_or_insert_with(|| Php::new(s, open_tag));
        if match s.get(k + 2) {
            Some(b'=') => php.code(k + 3),
            _ => php.statement(k + 2),
        } {
            return true;
        }
        from = next(s, what, k + 2);
    }
    false
}

/// The first bytes of the binary formats an upload may be, lowercased.
const MAGIC: [&[u8]; 14] = [
    b"%pdf-",
    b"\xff\xd8\xff",
    b"\x89png",
    b"gif8",
    b"riff",
    b"ii*\0",
    b"mm\0*",
    b"\0\0\x01\0",
    b"\xd0\xcf\x11\xe0",
    b"{\\rtf",
    b"id3",
    b"flac",
    b"oggs",
    b"\x1ae\xdf\xa3",
];

/// Whether a file says it is one of them.
fn binary(s: &[u8]) -> bool {
    // ISO media (mp4, mov, heif) has `ftyp` at 4
    MAGIC.iter().any(|m| s.starts_with(m)) || s.get(4..8) == Some(b"ftyp")
}

/// `<?` read in [`shell_like`].
const OPENERS: usize = 64;

/// Whether a `<?` opens a statement that runs something, in plain text: up to
/// the first byte that is none, 256 at most, a `;` or `?>`, and a `(`, a
/// backtick or an include. Compressed bytes that read as [`short_tag`] by chance
/// do not. True when there are more than [`OPENERS`].
fn shell_like(s: &[u8]) -> bool {
    let n = s.len();
    // the next one from `i` on; found once, not by each opener in front of it
    fn ahead(at: &mut Option<usize>, i: usize, find: impl Fn(usize) -> Option<usize>) -> usize {
        match *at {
            Some(k) if k >= i => k,
            _ => *at.insert(find(i).unwrap_or(usize::MAX)),
        }
    }
    let byte = |i: usize, f: fn(u8) -> bool| Some(i + s[i..].iter().position(|&b| f(b))?);
    let (mut none, mut close, mut semi, mut exec) = (None, None, None, None);
    let (mut include, mut require) = (None, None);
    let mut from = next(s, b"<?", 0);
    let mut seen = 0;
    while let Some(p) = from {
        seen += 1;
        if seen > OPENERS {
            return true;
        }
        let i = p + 2;
        let most = ahead(&mut none, i, |i| {
            byte(i, |b| !matches!(b, b' '..=b'~' | b'\t' | b'\n' | b'\r'))
        })
        .min(n)
        .min(p + 258);
        let tag = ahead(&mut close, i, |i| next(s, b"?>", i));
        let end = most.min(tag);
        // where one of these words ends in it, or at the byte that stopped it
        let words = (end + 1).min(n).saturating_sub(6);
        if (tag < most || ahead(&mut semi, i, |i| byte(i, |b| b == b';')) < end)
            && (ahead(&mut exec, i, |i| byte(i, |b| matches!(b, b'(' | b'`'))) < end
                || ahead(&mut include, p, |i| next(s, b"include", i)) < words
                || ahead(&mut require, p, |i| next(s, b"require", i)) < words)
        {
            return true;
        }
        from = next(s, b"<?", i);
    }
    false
}

/// [`short_tag`], but not where only chance put it: in a file that says it is
/// binary, with nothing in plain text behind any `<?` that runs something.
pub fn short_tag_code(s: &[u8]) -> bool {
    short_tag(s) && (!binary(s) || shell_like(s))
}

/// The XML-style processing instructions that real files carry and PHP cannot
/// parse, at the `<?` at `k`.
fn inert(s: &[u8], k: usize) -> bool {
    [
        &b"xml"[..],
        b"xml-stylesheet",
        b"xpacket",
        b"mso-application",
    ]
    .iter()
    .any(|name| {
        let i = k + 2;
        if !s[i..].starts_with(name) {
            return false;
        }
        let attr = run(s, i + name.len(), space);
        if attr == i + name.len() || !s.get(attr).is_some_and(|&b| alpha(b)) {
            return false;
        }
        let eq = run(s, attr, |b| word(b) || matches!(b, b':' | b'-'));
        let eq = run(s, eq, space);
        s.get(eq) == Some(&b'=') && !matches!(s.get(eq + 1), Some(b'=' | b'>'))
    })
}

/// Any `<?` but those, or `<script language=php`.
pub fn opener_loose(s: &[u8]) -> bool {
    let mut from = next(s, b"<?", 0);
    while let Some(k) = from {
        if !inert(s, k) {
            return true;
        }
        from = next(s, b"<?", k + 2);
    }
    let mut from = next(s, b"<script", 0);
    while let Some(k) = from {
        let lang = run(s, k + 7, space);
        if lang > k + 7 && s[lang..].starts_with(b"language") {
            let eq = run(s, lang + 8, space);
            if s.get(eq) == Some(&b'=') {
                let mut v = run(s, eq + 1, space);
                v += usize::from(matches!(s.get(v), Some(b'\'' | b'"')));
                if s[v..].starts_with(b"php") {
                    return true;
                }
            }
        }
        from = next(s, b"<script", k + 7);
    }
    false
}
