//! Attack markers, found by one Aho-Corasick pass whose state survives chunk
//! boundaries. The needle list is the Lua shadow scan's (`cfm_body_facts.lua`
//! MARKERS), same names, so the two can be compared hit for hit (but for
//! `php_echo` in a binary format: see `PHP_ECHO_V`), and for the superglobal
//! needles (`sg_*`, 2026-12-16) and `b64_php` (2026-12-17), which the Lua
//! list does not have; the
//! verified ones (`O:<n>:"`, `C:<n>:"`, `<?=` followed by PHP, and the short
//! open tag `<?` followed by PHP) run as a small state machine beside it.

use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::dfa::DFA;
use aho_corasick::{Anchored, MatchKind};

/// (name, needle): found ASCII case-insensitively.
pub const NEEDLES: &[(&str, &str)] = &[
    ("php_tag", "<?php"),
    ("php_echo", "<?="),
    ("php_tag_pct", "%3c%3fphp"),
    ("php_echo_pct", "%3c%3f%3d"),
    ("php_tag_json", "\\u003c?php"),
    ("php_tag_json2", "\\u003c\\u003fphp"),
    ("eval", "eval("),
    ("assert", "assert("),
    ("b64_decode", "base64_decode"),
    ("gzinflate", "gzinflate"),
    ("str_rot13", "str_rot13"),
    ("create_func", "create_function"),
    ("shell_exec", "shell_exec"),
    ("passthru", "passthru("),
    ("system", "system("),
    ("proc_open", "proc_open"),
    ("fput_contents", "file_put_contents"),
    ("move_upload", "move_uploaded_file"),
    ("sess_obj", "_|o:"),
    ("jndi", "${jndi"),
    ("jndi_pct", "%24%7bjndi"),
    ("gopher", "gopher://"),
    ("phar", "phar://"),
    ("php_wrapper", "php://"),
    ("expect", "expect://"),
    ("union_select", "union select"),
    ("union_sel_enc", "union+select"),
    ("union_sel_pct", "union%20select"),
    ("union_all", "union all select"),
    ("info_schema", "information_schema"),
    // five characters of the base64 alphabet: in content only as a word
    // (`WS_B374K_V`)
    ("ws_b374k", "b374k"),
    ("ws_c99", "c99shell"),
    ("ws_r57", "r57shell"),
    ("ws_indoxploit", "indoxploit"),
    ("ws_0byt3m1n1", "0byt3m1n1"),
    ("ws_weevely", "weevely"),
    // PHP's request superglobals (2026-12-16): a shell that names no
    // function (`$f = $_GET[1]; $f($_POST[2]);`) still reads one. Facts, not a
    // verdict: every PHP file an editor saves has them too.
    ("sg_get", "$_get"),
    ("sg_post", "$_post"),
    ("sg_request", "$_request"),
    ("sg_cookie", "$_cookie"),
    ("sg_server", "$_server"),
    ("sg_files", "$_files"),
    ("sg_globals", "$globals"),
    // base64("<?php") (2026-12-17): the start of a smuggled PHP payload, what
    // CFM's rule 438 looks for. Wider than 438 (case-insensitive, anywhere,
    // not only where a base64 value starts), so it is in every part 438 can
    // hit that the parser scans. 438 reads the raw body; not scanned here:
    // what PHP never reads (part headers other than Content-Disposition /
    // Content-Type, a part PHP skips, the multipart preamble and epilogue),
    // a part whose first bytes are an archive (`Policy::scan`), a part past
    // `max_parts`. Only `<?php`: the 4-character `<?=` / `<? ` forms (`PD89`,
    // `PD8g`) collide with ordinary base64, and 438 left them out for that.
    ("b64_php", "pd9waha"),
];

/// Ids past the needles: the verified markers.
pub const PHP_OBJ: u16 = NEEDLES.len() as u16;
pub const PHP_COBJ: u16 = NEEDLES.len() as u16 + 1;
/// `<?=` followed by PHP-shaped bytes: `$`, a backtick, `(`, or a name
/// (`\` allowed in it) then `(`; spaces, `@` and `\` may stand in front. Reported as `php_echo`. In a known binary
/// format the bare needle is a chance match (`<?=` is three bytes: every
/// such hit in an image, a PDF or a zip on 2026-12-15 was one), so there
/// only this verified form counts; elsewhere only the bare one does.
pub const PHP_ECHO_V: u16 = NEEDLES.len() as u16 + 2;
/// The short open tag `<?` followed by PHP (2026-12-16): `<?` then white
/// space (so never `<?php`, `<?=` or `<?xml`), then within 40 bytes `$`, a
/// backtick, `(`, a name (`\` allowed in it) then `(`, or one of the
/// statements a short-tag shell opens with (`echo`, `print`, `eval`,
/// `include`, `require`, `return`, …) then white space; `@` and `\` may
/// stand in front. Reported as `php_short`. With `short_open_tag` on, PHP
/// runs `<? system($_GET[c]); ?>` as it runs `<?php`: no needle saw it.
pub const PHP_SHORT_V: u16 = NEEDLES.len() as u16 + 3;
/// `b374k` as a word (2026-12-29): no base64 character (`[A-Za-z0-9+/_-]`) on
/// either side. Reported as `ws_b374k`, at the name's own place. The bare
/// needle turns up by chance once in 270 MB of base64 (4 of 64^5), and one is
/// enough for rule 418, so in content only this form counts; in a part's names
/// (short, and `b374k-2.8.php` is one) the bare needle does. Said right after
/// the bare one, or with the next slice's first byte when the name ends its
/// slice, or by `Matcher::ends_in_word` where the content ends.
pub const WS_B374K_V: u16 = NEEDLES.len() as u16 + 4;
pub const COUNT: usize = NEEDLES.len() + 5;
/// The bare `<?=` needle's id.
pub const PHP_ECHO: u16 = 1;
/// The bare `b374k` needle's id.
pub const WS_B374K: u16 = 30;
const _: () = assert!(NEEDLES.len() > 1);
const _: () = {
    let n = NEEDLES[WS_B374K as usize].1.as_bytes();
    assert!(n.len() == 5 && n[0] == b'b' && n[1] == b'3' && n[2] == b'7');
};

/// A character of either base64 alphabet (the padding is none: it ends a run).
const fn b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

pub fn name(id: u16) -> &'static str {
    match id {
        PHP_OBJ => "php_obj",
        PHP_COBJ => "php_cobj",
        PHP_ECHO_V => "php_echo",
        PHP_SHORT_V => "php_short",
        WS_B374K_V => "ws_b374k",
        _ => NEEDLES.get(id as usize).map(|n| n.0).unwrap_or("?"),
    }
}

/// The compiled needles, shared by every scan.
pub struct Needles {
    dfa: DFA,
}

impl Needles {
    pub fn new() -> Needles {
        let dfa = DFA::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true)
            .start_kind(aho_corasick::StartKind::Unanchored)
            .build(NEEDLES.iter().map(|n| n.1))
            .expect("the marker needles compile");
        Needles { dfa }
    }
}

impl Default for Needles {
    fn default() -> Self {
        Needles::new()
    }
}

/// One stream's matcher state: the automaton's state and the verified
/// markers' (`[oc]:<digits>:"`).
#[derive(Clone)]
pub struct Matcher {
    sid: StateID,
    obj: u8,         // 0 idle, 1 saw o/c, 2 saw ':', 3 in digits, 4 saw ':' after digits
    obj_kind: u16,   // PHP_OBJ or PHP_COBJ
    echo: u8,        // after `<?=`: 0 idle, 1 spaces, 2 in a name, 3 spaces after it
    echo_n: u8,      // bytes spent in states 1..3 (bounded)
    lt: bool,        // the last byte was `<`
    short: u8, // after `<?`: 0 idle, 1 wants white space, 2 spaces, 3 in a name, 4 spaces after it
    short_n: u8, // bytes spent in states 1..4 (bounded)
    sname: [u8; 12], // the name being read in state 3 (lowercase, first 12 bytes)
    sname_len: u8,
    tail: [u8; 5], // the last bytes of the slices before, the newest last; 0 before the first
    word: bool,    // the last slice ended in a `b374k` with no base64 character before it
}

/// The statements a short-tag shell opens with, after `<? `.
const SHORT_STMTS: &[&[u8]] = &[
    b"echo",
    b"print",
    b"eval",
    b"include",
    b"include_once",
    b"require",
    b"require_once",
    b"return",
];

impl Matcher {
    pub fn new(n: &Needles) -> Matcher {
        let sid = n.dfa.start_state(Anchored::No).expect("unanchored start");
        Matcher {
            sid,
            obj: 0,
            obj_kind: PHP_OBJ,
            echo: 0,
            echo_n: 0,
            lt: false,
            short: 0,
            short_n: 0,
            sname: [0; 12],
            sname_len: 0,
            tail: [0; 5],
            word: false,
        }
    }

    /// A matcher that begins in the middle of a content, behind `before`: no
    /// marker reaches back into it, but a name right behind it is no word.
    pub fn behind(n: &Needles, before: &[u8]) -> Matcher {
        let mut m = Matcher::new(n);
        m.tail[4] = before.last().copied().unwrap_or(0);
        m
    }

    /// The content ended: does it end in a `b374k` that is a word?
    pub fn ends_in_word(&self) -> bool {
        self.word
    }

    /// Feed bytes; `hit(id, end_offset_in_this_slice)` for every match ending here.
    #[inline]
    pub fn feed(&mut self, n: &Needles, bytes: &[u8], mut hit: impl FnMut(u16, usize)) {
        let dfa = &n.dfa;
        if let Some(&b) = bytes.first() {
            if std::mem::take(&mut self.word) && !b64(b) {
                hit(WS_B374K_V, 0);
            }
        }
        for (i, &b) in bytes.iter().enumerate() {
            let lb = b.to_ascii_lowercase();
            // `<?=` then PHP: this byte continues what the last `<?=` began
            if self.echo != 0 {
                self.echo_n = self.echo_n.saturating_add(1);
                let ws = matches!(b, b' ' | b'\t' | b'\r' | b'\n');
                let name = lb.is_ascii_lowercase() || b == b'_';
                self.echo = match (self.echo, b) {
                    _ if self.echo_n > 40 => 0,
                    (1 | 3, _) if ws => self.echo,
                    // `@` (no warnings) and `\` (the global namespace) may
                    // stand before the expression; `(` opens one
                    (1, b'@' | b'\\') => 1,
                    (1, b'$' | b'`' | b'(') | (2 | 3, b'(') => {
                        hit(PHP_ECHO_V, i);
                        0
                    }
                    (1, _) if name => 2,
                    (2, _) if name || b.is_ascii_digit() || b == b'\\' => 2,
                    (2, _) if ws => 3,
                    _ => 0,
                };
            }
            // `<?` then white space then PHP: this byte continues what the
            // last `<?` began, or starts a new one
            if self.short != 0 {
                self.short_n = self.short_n.saturating_add(1);
                let ws = matches!(b, b' ' | b'\t' | b'\r' | b'\n');
                let name = lb.is_ascii_lowercase() || b == b'_';
                // a name longer than the buffer (sname_len past it) is no
                // statement; never slice past the buffer
                let stmt = |m: &Matcher| {
                    let l = m.sname_len as usize;
                    l <= m.sname.len() && SHORT_STMTS.contains(&&m.sname[..l])
                };
                self.short = match (self.short, b) {
                    _ if self.short_n > 40 => 0,
                    (1, _) if ws => 2,
                    (1, _) => 0,
                    (2 | 4, _) if ws => self.short,
                    (2, b'@' | b'\\') => 2,
                    (2, b'$' | b'`' | b'(') | (3 | 4, b'(') => {
                        hit(PHP_SHORT_V, i);
                        0
                    }
                    (3, _) if ws && stmt(self) => {
                        hit(PHP_SHORT_V, i);
                        0
                    }
                    (2, _) if name => {
                        self.sname[0] = lb;
                        self.sname_len = 1;
                        3
                    }
                    (3, _) if name || b.is_ascii_digit() || b == b'\\' => {
                        if (self.sname_len as usize) < self.sname.len() {
                            self.sname[self.sname_len as usize] = lb;
                            self.sname_len += 1;
                        } else {
                            // longer than any statement: a plain name
                            self.sname_len = self.sname.len() as u8 + 1;
                        }
                        3
                    }
                    (3, _) if ws => 4,
                    _ => 0,
                };
            }
            if self.lt && b == b'?' {
                self.short = 1;
                self.short_n = 0;
                self.sname_len = 0;
            }
            self.lt = b == b'<';
            self.sid = dfa.next_state(Anchored::No, self.sid, b);
            if dfa.is_match(self.sid) {
                for k in 0..dfa.match_len(self.sid) {
                    let id = dfa.match_pattern(self.sid, k).as_u32() as u16;
                    if id == PHP_ECHO {
                        self.echo = 1;
                        self.echo_n = 0;
                    }
                    hit(id, i);
                    if id == WS_B374K {
                        // the byte before the name, in this slice or in those before.
                        // An index, not a shift of a u64 by `i`: rustc 1.100.1 read the
                        // shifted byte ahead of the checks around it, with any `i`, and
                        // the worker died (2026-12-29; codegen-units = 1, as the module)
                        let before = match i.checked_sub(5) {
                            Some(j) => bytes[j],
                            None => self.tail[i],
                        };
                        match bytes.get(i + 1) {
                            _ if b64(before) => {}
                            Some(&after) if b64(after) => {}
                            Some(_) => hit(WS_B374K_V, i),
                            None => self.word = true, // the next slice says
                        }
                    }
                }
            }
            self.obj = match (self.obj, lb) {
                (4, b'"') => {
                    hit(self.obj_kind, i);
                    0
                }
                (3, b'0'..=b'9') => 3,
                (3, b':') => 4,
                (2, b'0'..=b'9') => 3,
                (1, b':') => 2,
                (_, b'o') => {
                    self.obj_kind = PHP_OBJ;
                    1
                }
                (_, b'c') => {
                    self.obj_kind = PHP_COBJ;
                    1
                }
                _ => 0,
            };
        }
        for &b in &bytes[bytes.len().saturating_sub(5)..] {
            self.tail.rotate_left(1);
            self.tail[4] = b;
        }
    }
}
