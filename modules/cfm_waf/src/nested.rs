//! Rule 338, `detect_b64_nested` of CFM's `cfm_waf_detectors.lua`: what a field, or a string
//! of a JSON body, holds in base64, where that text holds base64 PHP itself, or a command
//! that writes a file ([`crate::shell`]).

use memchr::memmem;

use crate::checks::Said;
use crate::fields::content_type;
use crate::req::{has, Req};
use crate::shell;
use crate::tf::{json_doc, json_unescape_ascii, lua_base64};

/// A shorter one holds no opener with code behind it.
pub const MIN: usize = 40;
/// What a byte of a value costs: decoded, then read as 331 reads the whole request.
const WORK: usize = 12;

/// A digit of either base64.
fn digit(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"+/-_".contains(&c)
}

/// Base64 `<?php` where a value may start.
fn opener(d: &[u8]) -> bool {
    memmem::find_iter(d, b"PD9waHA").any(|i| i == 0 || !digit(d[i - 1]))
}

fn look(r: &Req, v: &[u8]) -> Option<Said> {
    if v.len() < MIN {
        return None;
    }
    let mut b = Vec::new();
    let mut end = false;
    for &c in v {
        match c {
            b'\r' | b'\n' | b'\t' => {}
            b'=' => end = true,
            _ if end => return None,
            b' ' | b'-' => b.push(b'+'),
            b'_' => b.push(b'/'),
            _ if digit(c) => b.push(c),
            _ => return None,
        }
    }
    if !r.pay(WORK * b.len()) {
        return None;
    }
    // cut short by how much of a body is read
    if b.len() % 4 == 1 {
        b.pop();
    }
    let d = lua_base64(&b, false)?;
    if opener(&d) {
        return Some(Said::tag("NESTED_PHP_OPENER"));
    }
    let mut d = json_unescape_ascii(&d);
    d.make_ascii_lowercase();
    shell::write_exec(&d).map(|t| {
        Said::tag(match t {
            "FETCH_TO_EXEC" => "NESTED_SHELL_FETCH_TO_EXEC",
            "TOUCH_BACKDATE" => "NESTED_SHELL_TOUCH_BACKDATE",
            _ => "NESTED_SHELL_REDIRECT_TO_EXEC",
        })
    })
}

/// The strings of a JSON body that are base64 to their end: a quote, an escape (the quote
/// of JSON inside a string), or where the body was cut.
fn strings(r: &Req, text: &[u8]) -> Option<Said> {
    let mut at = 0;
    while let Some(i) = memchr::memchr(b'"', &text[at..]).map(|n| at + n + 1) {
        let n = text[i..].iter().take_while(|&&c| digit(c)).count();
        at = i;
        if n == 0 {
            continue;
        }
        at += n + text[i + n..].iter().take_while(|&&c| c == b'=').count();
        if matches!(text.get(at), None | Some(b'"' | b'\\')) {
            if let Some(said) = look(r, &text[i..at]) {
                return Some(said);
            }
        }
    }
    None
}

pub fn nested(r: &Req) -> Option<Said> {
    let mut hit = None;
    r.each(|f| {
        if hit.is_none() && f.at.len() >= MIN {
            hit = look(r, &f.value());
        }
    });
    let body = r.body();
    let read_only = [&b"get"[..], b"head"].iter().any(|m| r.q.method.eq_ignore_ascii_case(m));
    if hit.is_some() || read_only || body.is_empty() {
        return hit;
    }
    let json = json_doc(body) || has(&content_type(r.q.headers).to_ascii_lowercase(), "json");
    if !json || !r.pay(4 * body.len()) {
        return None;
    }
    let all = json_unescape_ascii(body);
    // of base64 on many lines
    let mut text = Vec::with_capacity(all.len());
    let mut at = 0;
    while let Some(i) = memchr::memchr(b'\\', &all[at..]).map(|n| at + n) {
        text.extend_from_slice(&all[at..i]);
        at = match all.get(i + 1) {
            Some(b'r' | b'n' | b't') => i + 2,
            _ => {
                text.push(b'\\');
                i + 1
            }
        };
    }
    text.extend_from_slice(&all[at..]);
    strings(r, &text)
}
