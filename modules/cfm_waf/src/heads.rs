//! Checks of the request line and the headers: rules 102, 103, 201, 308, 604, 608,
//! 609, 610, 10023 and 10032, each the twin of the function of CFM's
//! (`cfm_waf_detectors.lua`) that its text names. What is a list there stands in the
//! rules file, where its rule needs one ([`List`]).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

use crate::checks::Said;
use crate::client::{is_v4, without_port};
use crate::request::Asked;
use crate::rules::{first_header, header_lines, trim_ows, MAX_VALUE};
use crate::tf::{lua_normalize, url_decode_once};

/// Strings a rule gives a check by name: `"lists": {"machine": ["/api"], …}`.
pub struct List {
    pub ac: AhoCorasick,
    pub strings: Vec<Vec<u8>>,
    /// The same, for whether a word is one: however many there are.
    pub set: HashSet<Vec<u8>>,
    /// The tag of each, in a list that is by tag.
    pub tags: Vec<String>,
}

impl List {
    /// Whether one of them stands in `v`.
    fn within(&self, v: &[u8]) -> bool {
        self.ac.is_match(v)
    }

    /// The tags of those in `v`, each once, in the file's order.
    pub(crate) fn tags_in(&self, v: &[u8]) -> Vec<&str> {
        if !self.within(v) {
            return Vec::new();
        }
        let mut there = vec![false; self.strings.len()];
        let mut left = there.len();
        for m in self.ac.find_overlapping_iter(v) {
            let t = &mut there[m.pattern().as_usize()];
            if !std::mem::replace(t, true) {
                left -= 1;
                if left == 0 {
                    break;
                }
            }
        }
        let mut out: Vec<&str> = Vec::new();
        for (tag, _) in self.tags.iter().zip(there).filter(|(_, t)| *t) {
            if out.last() != Some(&tag.as_str()) {
                out.push(tag);
            }
        }
        out
    }
}

/// Lua's `%s`.
fn space(c: &u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

// N: known where it is compiled, a comparison is an instruction and not a call
fn find<const N: usize>(h: &[u8], n: &[u8; N]) -> Option<usize> {
    h.windows(N).position(|w| w == n)
}

fn has<const N: usize>(h: &[u8], n: &[u8; N]) -> bool {
    find(h, n).is_some()
}

fn number(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn counted(tag: &'static str, n: usize) -> Option<Said> {
    Some(Said {
        number: number(n),
        ..Said::tag(tag)
    })
}

/// A name between two `/` of at least as many bytes is a hit of rule 102's.
pub(crate) const LONG_SEGMENT: usize = 800;

/// `detect_long_path_segment`, of a path up to its `?` or `#`: how long the longest
/// name between two `/` is. A path that holds a `data:` URI is a template's mistake.
pub fn long_segment(path: &[u8]) -> Option<Said> {
    let n = path.split(|&c| c == b'/').map(<[u8]>::len).max()?;
    if n < LONG_SEGMENT || data_uri(&path.to_ascii_lowercase()) {
        return None;
    }
    counted("SEG", n)
}

/// `path_has_data_uri_artifact`: `;base64,`, or `data:` with a type and a `,` or `;`.
fn data_uri(low: &[u8]) -> bool {
    // what follows [%w][%w.+-]*
    fn word(s: &[u8]) -> Option<&[u8]> {
        let of = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-');
        s.first().filter(|c| c.is_ascii_alphanumeric())?;
        Some(&s[s.iter().position(|c| !of(c)).unwrap_or(s.len())..])
    }
    let named = |s: &[u8]| {
        let sub = word(s)?.strip_prefix(b"/")?;
        word(sub)?.first().filter(|c| matches!(c, b',' | b';')).map(|_| ())
    };
    let data = |(i, w): (usize, &[u8])| w == b"data:" && named(&low[i + 5..]).is_some();
    has(low, b";base64,") || low.windows(5).enumerate().any(data)
}

/// How much of a path rule 103 reads (CFM's `uri_scan_len` as it ships: at another
/// one the Lua does not ask).
const PATH_READ: usize = 8192;

/// `detect_raw_path_dotdot`, of the path as it was sent: a name that is `..`, decoded
/// twice, `\` as `/`.
pub fn dotdot(raw: &[u8]) -> bool {
    let p = raw.split(|&c| c == b'?').next().unwrap_or(raw);
    // all of it is looked at for a dot, as there
    let near = |i: usize| match p[i] {
        b'.' => p.get(i + 1) == Some(&b'.'),
        b'%' => {
            let s = &p[i + 1..];
            matches!(s.strip_prefix(b"25").unwrap_or(s), [b'2', b'e' | b'E', ..])
        }
        _ => false,
    };
    if !(0..p.len()).any(near) {
        return false;
    }
    let mut s = lua_normalize(&p[..p.len().min(PATH_READ)]);
    s.iter_mut().filter(|c| **c == b'\\').for_each(|c| *c = b'/');
    has(&s, b"/../") || s.ends_with(b"/..")
}

/// `detect_range_abuse`, of a Range that stands once: longer than any client's, or
/// 8 ranges and more.
pub fn range(v: &[u8]) -> Option<Said> {
    if v.len() > 512 {
        return counted("RANGE_OVERSIZED", v.len());
    }
    let commas = v.iter().filter(|&&c| c == b',').count();
    if commas < 7 {
        return None;
    }
    counted("MANY_RANGES", commas + 1)
}

/// What follows a parameter's name in a Content-Type: `%s*=%s*`.
fn assigned(s: &[u8]) -> Option<&[u8]> {
    skip(skip(s).strip_prefix(b"=")?).into()
}

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().position(|c| !space(c)).unwrap_or(s.len())..]
}

/// Each place in `s` behind `name`.
fn behind<'a, const N: usize>(s: &'a [u8], name: &'static [u8; N]) -> impl Iterator<Item = &'a [u8]> {
    let at = s.windows(N).enumerate();
    at.filter(move |(_, w)| w == name).map(move |(i, _)| &s[i + N..])
}

/// `charset_is_safe`: every one that keeps ASCII as it is. The families are here, the
/// names in the list.
fn safe_charset(cs: &[u8], names: &List) -> bool {
    let digits = |s: &[u8], n| n == s.len() && s.iter().all(u8::is_ascii_digit);
    let iso = cs.strip_prefix(b"iso-8859-").or(cs.strip_prefix(b"iso8859-"));
    let win = cs.strip_prefix(b"windows-125").or(cs.strip_prefix(b"cp125"));
    names.strings.iter().any(|s| s == cs)
        || iso.is_some_and(|d| digits(d, 1) || digits(d, 2))
        || win.is_some_and(|d| digits(d, 1))
}

/// `detect_content_type_anomaly`, of a Content-Type that stands once, in lower case.
pub fn content_type(ct: &[u8], lists: &[List]) -> Option<Said> {
    let run = |s: &[u8], of: fn(&u8) -> bool| s.iter().take_while(|c| of(c)).count();
    if has(ct, b"charset") {
        let quoted = behind(ct, b"charset").find_map(|s| {
            let s = assigned(s)?.strip_prefix(b"\"")?;
            let n = s.iter().position(|&c| c == b'"').filter(|&n| n > 0)?;
            Some(&s[..n])
        });
        let plain = || {
            behind(ct, b"charset").find_map(|s| {
                let s = assigned(s)?;
                let n = run(s, |c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'));
                (n > 0).then(|| &s[..n])
            })
        };
        if let Some(cs) = quoted.or_else(plain).filter(|cs| !safe_charset(cs, &lists[0])) {
            return Some(Said {
                value: Some(cs[..cs.len().min(32)].to_vec()),
                ..Said::tag("CT_CHARSET_BYPASS")
            });
        }
        if behind(ct, b"charset").nth(1).is_some() {
            return Some(Said::tag("CT_MULTI_CHARSET"));
        }
    }
    if has(ct, b"boundary") {
        if behind(ct, b"boundary").filter_map(assigned).nth(1).is_some() {
            return Some(Said::tag("CT_MULTI_BOUNDARY"));
        }
        let value = behind(ct, b"boundary").find_map(|s| {
            let s = assigned(s)?;
            let n = run(s, |c| !space(c) && !matches!(c, b';' | b','));
            (n > 0).then(|| &s[..n])
        });
        let v = value.unwrap_or(b"");
        let v = v.strip_prefix(b"\"").unwrap_or(v);
        let v = v.strip_suffix(b"\"").unwrap_or(v);
        let legal = |c: &u8| c.is_ascii_alphanumeric() || b"'()+_,./:=?-".contains(c);
        if !v.iter().all(legal) {
            return Some(Said::tag("CT_BAD_BOUNDARY"));
        }
    }
    None
}

/// `detect_cve_php2shell_tool`'s boundary, of a Content-Type in lower case, every
/// line of it: one the tool of CVE-2026-109619 makes.
pub fn php2shell_boundary(ct: &[u8]) -> bool {
    if !has(ct, b"poc") && !has(ct, b"php") {
        return false;
    }
    let end = |c: &u8| space(c) || matches!(c, b'"' | b';' | b',');
    // from one match to the next, as gmatch: what a value ends in may open another
    let (mut at, mut rest) = (true, ct);
    loop {
        let Some(i) = find(rest, b"boundary") else {
            return false;
        };
        let opens = if i == 0 { at } else { matches!(rest[i - 1], b';' | b',') || space(&rest[i - 1]) };
        rest = &rest[i + 8..];
        at = false;
        let Some(v) = assigned(rest).filter(|_| opens) else {
            continue;
        };
        let v = v.strip_prefix(b"\"").unwrap_or(v);
        let n = v.iter().position(end).unwrap_or(v.len());
        if php2shell(&v[..n]) {
            return true;
        }
        rest = &v[n..];
    }
}

fn php2shell(v: &[u8]) -> bool {
    let digits = |of: &[u8], n| {
        let d = v.strip_prefix(of);
        d.is_some_and(|d| d.len() == n && d.iter().all(u8::is_ascii_digit))
    };
    if digits(b"b7kqpoc61", 1) || digits(b"uctxpoc20", 2) {
        return true;
    }
    let dashes = v.iter().take_while(|&&c| c == b'-').count();
    if let [b'n', b'p', b'h', b'p', b'6', b'1', b'8' | b'9', ..] = v[dashes..] {
        if dashes <= 70 {
            return true;
        }
    }
    // the last of the name counts that such bytes alone stand in front of
    let of = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.');
    let run = v.iter().take_while(|c| of(c)).count();
    let last = v[..run].windows(9).rposition(|w| w == b"php2shell");
    last.is_some_and(|n| n <= 80)
}

/// A header's name, whatever the case of its letters: the key of a map that a
/// thousand of them go through without a copy.
#[derive(Eq)]
pub(crate) struct Name<'a>(pub(crate) &'a [u8]);

impl PartialEq for Name<'_> {
    fn eq(&self, o: &Name) -> bool {
        self.0.eq_ignore_ascii_case(o.0)
    }
}

impl Hash for Name<'_> {
    fn hash<H: Hasher>(&self, h: &mut H) {
        let mut low = [0; 32];
        for c in self.0.chunks(32) {
            let low = &mut low[..c.len()];
            low.copy_from_slice(c);
            low.make_ascii_lowercase();
            h.write(low);
        }
    }
}

/// Whether a value may hold what [`shellshock`] looks for, and whether one of Log4j's
/// lookups ([`crate::body::lookup_header`]).
pub(crate) fn near(v: &[u8]) -> (bool, bool) {
    // no early end: it reads many bytes at a time
    let (brace, percent) = v.iter().fold((false, false), |(b, p), c| (b | (*c == b'{'), p | (*c == b'%')));
    let encoded = || has(v, b"%24%7") || has(v, b"%24{") || has(v, b"$%7");
    (brace && has(v, b"() {") || percent && has(v, b"%28%29"), brace && has(v, b"${") || percent && encoded())
}

/// `detect_shellshock`: a header whose value, decoded once, holds a function as bash
/// wrote one into its environment. One that is repeated is not read, as there.
pub fn shellshock(q: &Asked) -> Option<Said> {
    let mut lines: Option<HashMap<Name, usize>> = None;
    for (name, v) in q.headers.iter().filter(|(_, v)| near(v).0) {
        let mut v = v.to_vec();
        url_decode_once(&mut v);
        let opens = |s: &[u8]| skip(s).starts_with(b"{");
        if !behind(&v, b"()").any(opens) {
            continue;
        }
        // counted once: every line of a thousand may come this far
        let lines = lines.get_or_insert_with(|| {
            let mut n = HashMap::with_capacity(q.headers.len());
            for (k, _) in q.headers {
                *n.entry(Name(k)).or_insert(0) += 1;
            }
            n
        });
        if lines[&Name(name)] == 1 {
            return Some(Said {
                value: Some(name[..name.len().min(MAX_VALUE)].to_ascii_lowercase()),
                ..Said::tag("SHELLSHOCK_HDR")
            });
        }
    }
    None
}

/// `detect_smuggling_cl`: a Content-Length and a Transfer-Encoding that two servers
/// may read apart.
pub fn smuggling(q: &Asked) -> Option<Said> {
    let of = |name| (first_header(q.headers, name), header_lines(q.headers, name));
    let ((cl, cls), (te, tes)) = (of(b"content-length"), of(b"transfer-encoding"));
    let tag = if !cl.is_empty() && !te.is_empty() {
        "CL_AND_TE"
    } else if cls > 1 || cl.contains(&b',') && tes < 2 {
        "MULTI_CL"
    } else if tes > 1 {
        "MULTI_TE"
    } else if !cl.iter().all(u8::is_ascii_digit) {
        "CL_MALFORMED"
    } else if te.contains(&b',') {
        let te = te.to_ascii_lowercase();
        let end = te.iter().rposition(|c| !space(c)).map_or(0, |n| n + 1);
        let last = te[..end].rsplit(|c| *c == b',' || space(c)).next().unwrap_or(b"");
        if last.is_empty() || last == b"chunked" || !has(&te, b"chunked") {
            return None;
        }
        "MULTI_TE"
    } else {
        return None;
    };
    Some(Said::tag(tag))
}

/// So many bytes of headers are a flood.
pub(crate) const FLOOD: usize = 16 << 10;

/// A number for a header's name, whatever the case of its letters: for the thousand of one
/// request, where the map of the standard library takes most of the time all the rules
/// do. Each step multiplies by a number the client cannot know, another in each worker, and
/// keeps both halves of the product: a client who could choose names that share a number
/// would have each compared with all the others.
fn quick(name: &[u8]) -> u64 {
    static SECRET: OnceLock<(u64, u64)> = OnceLock::new();
    let (from, by) = *SECRET.get_or_init(|| {
        let r = RandomState::new();
        (r.hash_one(0), r.hash_one(1) | 1)
    });
    let step = |h: u64, w: u64| {
        let x = u128::from(h ^ w) * u128::from(by);
        x as u64 ^ (x >> 64) as u64
    };
    let mut h = step(from, name.len() as u64);
    for c in name.chunks(8) {
        let mut w = [0; 8];
        w[..c.len()].copy_from_slice(c);
        // letters in lower case; what else that makes alike is told apart by the name
        h = step(h, u64::from_le_bytes(w) | 0x2020_2020_2020_2020);
    }
    step(h, from)
}

/// `detect_header_flood`: the bytes of every header but Cookie and Authorization, a
/// repeated one with its first value.
pub fn flood(q: &Asked) -> Option<Said> {
    let counts = |k: &[u8]| {
        !k.eq_ignore_ascii_case(b"cookie") && !k.eq_ignore_ascii_case(b"authorization")
    };
    // never less than the sum below
    let most: usize = q.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    if most < FLOOD {
        return None;
    }
    // where the length of each name's value stands in `lens`, by the name; a slot is one
    // more than that
    let mut slots = vec![0u32; (q.headers.len() * 2).next_power_of_two()];
    let mut lens: Vec<(u64, &[u8], usize)> = Vec::with_capacity(q.headers.len());
    for (k, v) in q.headers.iter().filter(|(k, _)| counts(k)) {
        let as_sent = k.eq_ignore_ascii_case(b"content-length") || k.eq_ignore_ascii_case(b"transfer-encoding");
        let n = if as_sent { v.len() } else { trim_ows(v).len() };
        let h = quick(k);
        let mut at = h as usize & (slots.len() - 1);
        loop {
            match slots[at] {
                0 => {
                    lens.push((h, k, n));
                    slots[at] = lens.len() as u32;
                    break;
                }
                i => {
                    let of = &mut lens[i as usize - 1];
                    if of.0 == h && of.1.eq_ignore_ascii_case(k) {
                        if of.2 == 0 {
                            of.2 = n;
                        }
                        break;
                    }
                }
            }
            at = (at + 1) & (slots.len() - 1);
        }
    }
    let total = lens.iter().map(|(_, k, n)| k.len() + n + 4).sum();
    if total < FLOOD {
        return None;
    }
    counted("FLOOD", total)
}

/// nginx's own limit for a header line, name and all (`large_client_header_buffers`
/// as it ships).
const LINE: usize = 8192;

/// `detect_cve_php_oversized_auth`: an Authorization that nginx would refuse if it
/// did not take longer lines here (CVE-2026-129496). Every line of it.
pub fn oversized_auth(q: &Asked) -> Option<Said> {
    let lines = q.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(b"authorization"));
    let v = lines.map(|(_, v)| trim_ows(v)).find(|v| b"Authorization: ".len() + v.len() + 2 > LINE)?;
    let word = skip(v);
    let basic = word.len() > 5 && word[..5].eq_ignore_ascii_case(b"basic") && space(&word[5]);
    counted(if basic { "BASIC_OVERSIZE" } else { "OVERSIZE" }, v.len())
}

/// What a path is about, by a string in it.
#[derive(Clone, Copy, PartialEq)]
enum About {
    PasswordPage,
    Credentials,
    Backup,
    Font,
}

const ABOUT: [(&str, About); 18] = [
    ("/lost-password", About::PasswordPage),
    ("/reset-password", About::PasswordPage),
    ("/wp-login.php?action=lostpassword", About::PasswordPage),
    ("/passwd", About::Credentials),
    ("/password.txt", About::Credentials),
    ("/passwords.txt", About::Credentials),
    ("/credential.txt", About::Credentials),
    ("/credentials.txt", About::Credentials),
    ("/credential.json", About::Credentials),
    ("/credentials.json", About::Credentials),
    ("/secret.env", About::Credentials),
    ("/secrets.env", About::Credentials),
    ("/backup", About::Backup),
    ("/bak/", About::Backup),
    ("/old/", About::Backup),
    ("/restore", About::Backup),
    ("/archive", About::Backup),
    (".woff", About::Font),
];

/// Made on first use, once a worker.
fn about(path: &[u8]) -> Vec<About> {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = AC.get_or_init(|| AhoCorasick::new(ABOUT.map(|a| a.0)).expect("a few short strings"));
    let mut out = Vec::new();
    for m in ac.find_overlapping_iter(path) {
        let a = ABOUT[m.pattern().as_usize()].1;
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// `detect_bad_ua_scored`'s sum, for a User-Agent that is empty or a script's
/// library: what speaks for a tool in the rest of the request. The number is the
/// score, which the Lua compares with its threshold; the tag, what it is made of.
pub fn bad_ua(q: &Asked, lists: &[List]) -> Option<Said> {
    let [library, machine, secret] = lists else {
        return None;
    };
    let header = |name| first_header(q.headers, name).to_ascii_lowercase();
    let ua = header(b"user-agent");
    let mut tags = Vec::new();
    if ua.iter().all(space) {
        tags.push("UA_EMPTY");
    } else {
        tags.push(*library.tags_in(&ua).first()?);
    }
    let mut score = 2;
    let u = q.uri.unwrap_or(b"").to_ascii_lowercase();
    let method = q.method.to_ascii_lowercase();
    let ends = |l: &[&str]| l.iter().any(|s| u.ends_with(s.as_bytes()));
    let about = about(&u);
    let is = |a| about.contains(&a);

    let machine = machine.within(&u)
        || front_controller(&u, q.query.unwrap_or(b""))
        || matches!(&method[..], b"post" | b"put" | b"patch") && json_to_a_name(q, &header(b"content-type"));
    if method == b"head" {
        (score, _) = (score + 1, tags.push("HEAD"));
    }
    let secrets = secret.tags_in(&u);

    let sql = ends(&[".sql", ".sql.gz", ".sql.zip"]);
    let credentials = !is(About::PasswordPage)
        && (u == b"passwd"
            || is(About::Credentials)
            || ends(&["password.txt", "passwords.txt", "credential.txt", "credentials.txt"])
            || ends(&["credential.json", "credentials.json", "secret.env", "secrets.env"]));
    let archive = is(About::Backup) && ends(&[".zip", ".tar", ".gz", ".rar", ".tgz"]);
    let backup = sql || credentials || archive;

    let strict = !matches!(&method[..], b"get" | b"head") || !secrets.is_empty() || backup;
    if strict && !machine {
        if header(b"accept").is_empty() {
            (score, _) = (score + 1, tags.push("NO_ACCEPT"));
        }
        let entry = u.is_empty()
            || u == b"/"
            || ends(&[".map", ".json", ".xml", ".css", ".js", ".ico", ".png", ".jpg", ".gif", ".svg"])
            || is(About::Font);
        if !entry && header(b"referer").is_empty() {
            (score, _) = (score + 1, tags.push("NO_REFERER"));
        }
    }
    if !secrets.is_empty() {
        tags.extend(secrets);
        score += 4;
    }
    if backup {
        let kinds = [(sql, "URI_SQL_DUMP"), (credentials, "URI_CRED_FILE"), (archive, "URI_BACKUP_ARCHIVE")];
        tags.extend(kinds.iter().filter(|k| k.0).map(|k| k.1));
        score += 3;
    }
    Some(Said {
        tag: Cow::Owned(tags.join("+")),
        number: score,
        value: Some(ua[..ua.len().min(MAX_VALUE)].to_vec()),
    })
}

/// `is_front_controller_machine_query`: WooCommerce's and WordPress's own API, asked
/// for through the front page.
fn front_controller(path: &[u8], query: &[u8]) -> bool {
    if !(path.is_empty() || path.ends_with(b"/") || path.ends_with(b"/index.php")) {
        return false;
    }
    let low = query.to_ascii_lowercase();
    // the first of that name
    let value = |name: &[u8]| low.split(|&c| c == b'&').find_map(|p| p.strip_prefix(name));
    value(b"wc-api=").is_some_and(|v| !v.is_empty())
        || value(b"rest_route=").is_some_and(|v| v.starts_with(b"/") || v.starts_with(b"%2f"))
}

/// A JSON body for a site asked for by its name: a server's webhook, not a tool's.
fn json_to_a_name(q: &Asked, ct: &[u8]) -> bool {
    let ct = skip(ct);
    let end = ct.iter().position(|c| *c == b';' || space(c)).unwrap_or(ct.len());
    let json = ct[..end].strip_prefix(b"application/").is_some_and(|t| {
        let of = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-');
        let suffix = |t: &[u8]| !t.is_empty() && t.iter().all(of);
        t == b"json" || t.strip_suffix(b"+json").is_some_and(suffix)
    });
    let h = without_port(first_header(q.headers, b"host"));
    let h = h.strip_suffix(b".").unwrap_or(h);
    let v6 = |c: &u8| c.is_ascii_hexdigit() || matches!(c, b':' | b'.');
    json && !h.is_empty() && !is_v4(h) && !(h.contains(&b':') && h.iter().all(v6))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names that differ in two bytes, wherever those stand, get places of their own.
    #[test]
    fn no_shared_places() {
        let of: Vec<u8> = (b'a'..=b'z').chain(b'0'..=b'9').chain([b'-']).collect();
        for len in 2..=24 {
            for at in 0..len - 1 {
                let mut n = vec![0u32; 2048];
                for (a, b) in of.iter().flat_map(|a| of.iter().map(move |b| (a, b))).take(1000) {
                    let mut name = vec![b'x'; len];
                    (name[at], name[at + 1]) = (*a, *b);
                    n[quick(&name) as usize & 2047] += 1;
                }
                // thrown at random, 12 of the 1,000 never land in one
                assert!(n.iter().max() < Some(&12), "{len} {at}: {:?}", n.iter().max());
            }
        }
        // the change in one block taken back in the next: these shared numbers once
        for prefix in 0..200 {
            let name = |i: usize| {
                let two = |b: usize| if i >> b & 1 == 0 { "aaaaaaa0bbbpbbbp" } else { "aaaaaaapbbb0bbb0" };
                format!("x-{prefix:06}{}", (0..10).map(two).collect::<String>())
            };
            let all: std::collections::HashSet<u64> = (0..1000).map(|i| quick(name(i).as_bytes())).collect();
            assert_eq!(all.len(), 1000, "{prefix}");
        }
        assert_eq!(quick(b"X-Forwarded-For"), quick(b"x-forwarded-FOR"));
    }
}
