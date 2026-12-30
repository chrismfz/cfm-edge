//! What cfm_body says of a body, read whole, in its one line (`$cfm_body_facts`): rules 418,
//! 419 and 420, what `detect_body_facts_past` and `detect_body_facts_disguise` were in CFM's
//! `cfm_waf_detectors.lua` (`edge-native/0012-waf-body-rules` there says why each counts what
//! it does). The caller gives the line it read itself.

use std::borrow::Cow;

use crate::checks::Said;
use crate::req::Req;

/// A part, as the line has it.
#[derive(Default)]
struct Part<'a> {
    file: bool,
    name: &'a [u8],
    ext: &'a [u8],
    class: &'a [u8],
    /// its name or its type says another format than its bytes
    other: bool,
    marks: Vec<&'a [u8]>,
    /// those of them that end behind the first 32 KB of the body
    past: Vec<&'a [u8]>,
}

#[derive(Default)]
struct Facts<'a> {
    parts: Vec<Part<'a>>,
    past: bool,
    /// each part says which of its marks are past
    each: bool,
    glued: bool,
    cut: bool,
    dropped: bool,
    hidden: bool,
}

/// `parse_bf_part`.
fn part(t: &[u8]) -> Option<Part<'_>> {
    let mut at = t.splitn(7, |&c| c == b':');
    let kind = at.next()?;
    let [name, ext, _, class, rest] = [at.next()?, at.next()?, at.next()?, at.next()?, at.next()?];
    // behind the size stands no `:` but in `!name:`
    let rest = &t[t.len() - rest.len() - at.next().map_or(0, |r| r.len() + 1)..];
    let size = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    if size == 0 {
        return None;
    }
    let mut rest = &rest[size..];
    let mut took = |s: &str| rest.strip_prefix(s.as_bytes()).map(|r| rest = r).is_some();
    took("+");
    let other = took("~mm");
    took("~av");
    let rest = memchr::memmem::find(rest, b"!name:").map_or(rest, |n| &rest[..n]);
    let mut p = Part { file: kind == b"F", name, ext: ext.get(1..).unwrap_or(b""), class, other, ..Part::default() };
    for m in rest.strip_prefix(b"!").unwrap_or(b"").split(|&c| c == b'+').filter(|m| !m.is_empty()) {
        match m.strip_prefix(b"past_").filter(|m| !m.is_empty()) {
            Some(m) => p.past.push(m),
            None => p.marks.push(m),
        }
    }
    Some(p)
}

/// The line as `$cfm_body_facts` has it; None: not reported.
fn read(line: &[u8]) -> Option<Facts<'_>> {
    let blank = |c: &u8| crate::tf::lua_space(*c);
    let mut f = Facts::default();
    let mut enc = false;
    // whether the token before is a part
    let mut after = false;
    for t in line.split(blank).filter(|t| !t.is_empty()) {
        let was = std::mem::take(&mut after);
        if let [b'F' | b'f', b':', ..] = t {
            if let Some(p) = part(t) {
                f.parts.push(p);
                after = true;
            }
            continue;
        }
        let Some(eq) = memchr::memchr(b'=', t) else {
            continue;
        };
        let v = &t[eq + 1..];
        let count = || v.iter().all(u8::is_ascii_digit) && v.iter().any(|&c| c != b'0');
        match &t[..eq] {
            b"enc" => enc = true,
            b"past" => f.past = v == b"1",
            b"pm" => f.each = v == b"1",
            b"glued" => f.glued = v == b"1",
            b"drop" => f.dropped = count(),
            b"hidden" => f.hidden = count(),
            b"cut" => {
                f.cut = v == b"1";
                if f.cut && was {
                    f.parts.pop(); // it may be half a part
                }
            }
            _ => {}
        }
    }
    enc.then_some(f)
}

/// The source itself is there (`BF_PHP_CONTEXT`).
const PHP: [&str; 13] = [
    "php_tag", "php_tag_pct", "php_tag_json", "php_tag_json2", "php_echo", "php_echo_pct", "php_short", "ws_b374k", "ws_c99",
    "ws_r57", "ws_indoxploit", "ws_0byt3m1n1", "ws_weevely",
];
const CALLS: [&str; 14] = [
    "eval", "assert", "create_func", "shell_exec", "passthru", "system", "proc_open", "fput_contents", "move_upload",
    "gzinflate", "str_rot13", "php_wrapper", "phar", "expect",
];
const SENT: [&str; 7] = ["sg_get", "sg_post", "sg_request", "sg_cookie", "sg_server", "sg_files", "sg_globals"];
const SCRIPTS: [&str; 20] = [
    "php", "php2", "php3", "php4", "php5", "php6", "php7", "php8", "phtml", "pht", "phps", "phar", "inc", "shtml", "cgi", "pl",
    "asp", "aspx", "jsp", "jspx",
];
/// `BF_BINARY_CLASS` ...
const BINARY: [&str; 15] = [
    "jpeg", "png", "gif", "webp", "tiff", "ico", "pdf", "heif_mp4", "riff", "mkv", "mp3", "ogg", "flac", "ole", "rtf",
];
/// ... and what else `bf_binary` takes for one: the last six only in a field.
const BYTES: [&str; 9] = ["bin", "elf", "exe", "zip", "gzip", "bzip2", "xz", "rar", "7z"];
/// Text in an alphabet that has `<?=` in it (`cfm_body::ENCODED`): the short tags stand there by
/// chance, as in bytes.
const ENCODED: [&str; 2] = ["ps", "uu"];

fn one_of(l: &[&str], v: &[u8]) -> bool {
    l.iter().any(|x| x.as_bytes() == v)
}

/// The first of the list that is there.
fn first(marks: &[&[u8]], l: &[&'static str]) -> Option<&'static str> {
    l.iter().copied().find(|m| marks.contains(&m.as_bytes()))
}

impl Part<'_> {
    fn binary(&self) -> bool {
        one_of(&BINARY, self.class) || one_of(&BYTES[..if self.file { 3 } else { 9 }], self.class)
    }

    fn encoded(&self) -> bool {
        one_of(&ENCODED, self.class)
    }

    /// `bf_first_evidence`: the first mark that PHP stands here; in bytes `<?=` is one only
    /// next to a call or a superglobal, and `php_short` only where the caller says; in an encoded
    /// text `<?=` and `php_short` only next to one.
    fn php(&self, short: bool, of: impl Fn(&&str) -> bool) -> Option<&'static str> {
        let beside = || first(&self.marks, &CALLS).or(first(&self.marks, &SENT)).is_some();
        let chance = |m: &str| match m {
            "php_echo" => self.binary() || self.encoded(),
            "php_echo_pct" => self.binary(),
            "php_short" => self.encoded(),
            _ => false,
        };
        let there = |m: &&str| self.marks.contains(&m.as_bytes()) && (short || *m != "php_short") && of(m);
        PHP.iter().copied().find(|m| there(m) && (!chance(m) || beside()))
    }
}

/// The fields a code editor saves PHP in, by the path it posts to (`BF_PAST_EDITOR_FIELDS`)
/// and, where that is said, the query's `page`.
const EDITORS: [(&str, &str, &[&str]); 4] = [
    ("/wp-admin/admin-ajax.php", "", &["newcontent"]),
    ("/wp-admin/theme-editor.php", "", &["newcontent"]),
    ("/wp-admin/plugin-editor.php", "", &["newcontent"]),
    ("/wp-admin/admin.php", "wpcode-snippet-manager", &["wpcode_snippet_code", "wpcode_snippet_text"]),
];

/// `bf_editor_for`: the fields of this body that are an editor's.
fn editor(r: &Req, f: &Facts) -> &'static [&'static str] {
    const NONE: &[&str] = &[];
    let Some(raw) = r.q.raw_uri.filter(|_| !(f.cut || f.hidden || f.dropped)) else {
        return NONE;
    };
    let path = &raw[..memchr::memchr(b'?', raw).unwrap_or(raw.len())];
    let Some((_, page, fields)) = EDITORS.iter().find(|e| e.0.as_bytes() == path) else {
        return NONE;
    };
    if !page.is_empty() {
        let q = r.query();
        let pairs = || q.split(|&c| c == b'&');
        let mut pages = pairs().filter_map(|p| p.strip_prefix(b"page")).filter(|p| matches!(p, [] | [b'=', ..]));
        let same = pages.next().is_some_and(|v| v.get(1..) == Some(page.as_bytes())) && pages.next().is_none();
        if q.contains(&b'%') || pairs().any(|p| p[..p.iter().position(|&c| c == b'=').unwrap_or(p.len())].starts_with(b"page[")) || !same {
            return NONE;
        }
    }
    let once = |n: &&str| f.parts.iter().filter(|p| p.name == n.as_bytes()).count() < 2;
    if fields.iter().all(once) { fields } else { NONE }
}

fn facts<'a>(r: &Req<'_, 'a>) -> Option<Facts<'a>> {
    let line = r.q.facts.filter(|l| r.posted_body() && r.pay(4 * l.len()))?;
    read(line)
}

/// Rule 418: PHP behind what the rules on a body's bytes read of it, and in a file wherever it
/// stands ([`early`]).
pub fn past(r: &Req) -> Option<Said> {
    let f = facts(r)?;
    if !f.past {
        return early(&f);
    }
    let editor = editor(r, &f);
    let mut logged = None;
    for p in &f.parts {
        if p.marks.is_empty() || !p.file && one_of(editor, p.name) {
            continue;
        }
        let any = |l: &[&'static str]| l.iter().any(|m| [&p.marks, &p.past].iter().all(|l| l.contains(&m.as_bytes())));
        let all = !f.each || p.file && !p.past.is_empty();
        let short = !p.binary();
        let source = match all {
            true => p.php(short, |_| true),
            false if p.file => None,
            false => p.php(short, |m| p.past.contains(&m.as_bytes())),
        };
        let call = || {
            let c = first(&p.marks, &CALLS)?;
            (first(&p.marks, &SENT).is_some() && (all || any(&CALLS) || any(&SENT))).then_some(c)
        };
        let (mark, by) = match source {
            Some(m) => (m, ""),
            None => match call() {
                Some(c) => (c, "_SG"),
                None => continue,
            },
        };
        let tag = format!("PAST_{}{by}_{}", mark.to_ascii_uppercase(), if p.file { "FILE" } else { "FIELD" });
        let said = Said { tag: Cow::Owned(tag), ..Said::tag("") };
        // the one CFM blocks for goes in front of any it only logs
        if p.file && by.is_empty() {
            return Some(said);
        }
        logged = logged.or(Some(said));
    }
    // a file's is the clearer word than a field's
    early(&f).or(logged).or_else(|| f.hidden.then(|| Said::tag("HIDDEN")))
}

/// PHP in a file with no mark of its own past the window: `EARLY_<mark>_FILE`. CFM asks it behind
/// rules 402 and 415, whose block ends the check, so what it logs is what those let through.
fn early(f: &Facts) -> Option<Said> {
    let mark = f.parts.iter().filter(|p| p.file).find_map(|p| p.php(!p.binary(), |_| true))?;
    Some(Said { tag: Cow::Owned(format!("EARLY_{}_FILE", mark.to_ascii_uppercase())), ..Said::tag("") })
}

/// Rule 419: a file that is not what it says it is.
pub fn disguise(r: &Req) -> Option<Said> {
    let script = |e: &[u8]| one_of(&SCRIPTS, e) || e == b"htaccess";
    facts(r)?.parts.iter().filter(|p| p.file).find_map(|p| {
        if p.other && script(p.ext) {
            return Some(Said::tag("DISGUISE"));
        }
        let php = || p.php(false, |_| true).is_some() || first(&p.marks, &CALLS).is_some() && first(&p.marks, &SENT).is_some();
        (one_of(&BINARY, p.class) && php()).then(|| Said::tag("POLYGLOT"))
    })
}

/// Rule 420: the body's own delimiter inside a file.
pub fn glued(r: &Req) -> Option<Said> {
    facts(r)?.glued.then(|| Said::tag("GLUED"))
}
