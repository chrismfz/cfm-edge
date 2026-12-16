//! Attack markers, found by one Aho-Corasick pass whose state survives chunk
//! boundaries. The needle list is the Lua shadow scan's (`cfm_body_facts.lua`
//! MARKERS), same names, so the two can be compared hit for hit (but for
//! `php_echo` in a binary format, which this scanner no longer counts:
//! `weak`); the two
//! verified ones (`O:<n>:"`, `C:<n>:"`) run as a small state machine beside it.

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
    ("ws_b374k", "b374k"),
    ("ws_c99", "c99shell"),
    ("ws_r57", "r57shell"),
    ("ws_indoxploit", "indoxploit"),
    ("ws_0byt3m1n1", "0byt3m1n1"),
    ("ws_weevely", "weevely"),
];

/// Ids past the needles: the verified markers.
pub const PHP_OBJ: u16 = NEEDLES.len() as u16;
pub const PHP_COBJ: u16 = NEEDLES.len() as u16 + 1;
pub const COUNT: usize = NEEDLES.len() + 2;

/// Markers short enough to occur by chance in compressed bytes (`<?=` is
/// three): not counted in a part of a known binary format unless its name or
/// declared type is a script's (lib.rs `decide`).
pub fn weak(id: u16) -> bool {
    NEEDLES.get(id as usize).is_some_and(|n| n.0 == "php_echo")
}

pub fn name(id: u16) -> &'static str {
    match id {
        PHP_OBJ => "php_obj",
        PHP_COBJ => "php_cobj",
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
    obj: u8,       // 0 idle, 1 saw o/c, 2 saw ':', 3 in digits, 4 saw ':' after digits
    obj_kind: u16, // PHP_OBJ or PHP_COBJ
}

impl Matcher {
    pub fn new(n: &Needles) -> Matcher {
        let sid = n.dfa.start_state(Anchored::No).expect("unanchored start");
        Matcher {
            sid,
            obj: 0,
            obj_kind: PHP_OBJ,
        }
    }

    /// Feed bytes; `hit(id, end_offset_in_this_slice)` for every match ending here.
    #[inline]
    pub fn feed(&mut self, n: &Needles, bytes: &[u8], mut hit: impl FnMut(u16, usize)) {
        let dfa = &n.dfa;
        for (i, &b) in bytes.iter().enumerate() {
            self.sid = dfa.next_state(Anchored::No, self.sid, b);
            if dfa.is_match(self.sid) {
                for k in 0..dfa.match_len(self.sid) {
                    hit(dfa.match_pattern(self.sid, k).as_u32() as u16, i);
                }
            }
            let lb = b.to_ascii_lowercase();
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
    }
}
