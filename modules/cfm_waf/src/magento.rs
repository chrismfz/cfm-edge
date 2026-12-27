//! Checks of what Magento reads: rules 10027 and 10028 (CVE-2026-48356, "PolyShell"), 10038
//! (CVE-2024-34102, "CosmicSting") and 10039 to 10041 (CVE-2025-54236, "SessionReaper"),
//! the twins of the functions of CFM's (`cfm_waf_detectors.lua`) their texts name. Why each
//! name and route is one is said there; a change goes into both.
//!
//! Magento finds a parameter by its name without the `_`, in any case, in whatever its web
//! API is sent: so the names in a call are read once for all of these rules ([`Call`]).

use memchr::memmem::{find, find_iter};

use crate::checks::Said;
use crate::req::{has, Req};
use crate::tf::{json_unescape_ascii, lua_space};

fn said(tag: &'static str) -> Option<Said> {
    Some(Said::tag(tag))
}

/// Which of the names are in a request, a bit each.
const OPTIONS: u8 = 1;
const FILE_INFO: u8 = 2;
const CONTENT: u8 = 4;
const SOURCE_DATA: u8 = 8;
const SESSION_CONFIG: u8 = 16;
/// The three of a file in a cart's item.
const FILE: u8 = OPTIONS | FILE_INFO | CONTENT;
const NAMES: [(&[u8], u8); 5] = [
    (b"customoptions", OPTIONS),
    (b"fileinfo", FILE_INFO),
    (b"base64encodeddata", CONTENT),
    (b"sourcedata", SOURCE_DATA),
    (b"sessionconfig", SESSION_CONFIG),
];

fn mark(name: &[u8]) -> u8 {
    let is = |n: &[u8]| name.iter().filter(|c| **c != b'_').map(u8::to_ascii_lowercase).eq(n.iter().copied());
    NAMES.iter().find(|n| is(n.0)).map_or(0, |n| n.1)
}

fn skip(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&c| lua_space(c)).count()..]
}

/// `json_keys_hit`: a string with a `:` behind it. One that is cut short ends the walk.
fn json_names(b: &[u8]) -> u8 {
    let (mut all, mut i) = (0, 0);
    while let Some(q) = memchr::memchr(b'"', &b[i..]) {
        let from = i + q + 1;
        let (mut to, mut escaped) = (from, false);
        loop {
            match memchr::memchr2(b'"', b'\\', b.get(to..).unwrap_or(b"")) {
                None => return all,
                Some(n) if b[to + n] == b'"' => {
                    to += n;
                    break;
                }
                Some(n) => {
                    escaped = true;
                    to += n + 2;
                }
            }
        }
        i = to + 1;
        let behind = b[i..].iter().find(|c| !b" \t\r\n".contains(c));
        if behind == Some(&b':') {
            let key = &b[from..to];
            all |= if escaped { mark(&json_unescape_ascii(key)) } else { mark(key) };
        }
    }
    all
}

/// Each `<…` of it, up to the next `<` or `>`.
fn tags(b: &[u8]) -> impl Iterator<Item = &[u8]> {
    memchr::memchr_iter(b'<', b).map(|i| {
        let rest = &b[i + 1..];
        &rest[..memchr::memchr2(b'<', b'>', rest).unwrap_or(rest.len())]
    })
}

/// `xml_names_hit`: the elements and their attributes, without their namespaces.
fn xml_names(b: &[u8]) -> u8 {
    let run = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(c)).count();
    let local = |s: &[u8]| mark(&s[memchr::memrchr(b':', s).map_or(0, |i| i + 1)..]);
    let of = |tag: &[u8]| {
        let name = skip(tag);
        let name = name.strip_prefix(b"/").map_or(name, skip);
        let mut all = local(&name[..run(name)]);
        let mut rest = tag;
        while let Some(i) = rest.iter().position(|&c| lua_space(c)) {
            rest = &rest[i + 1..];
            let n = run(rest);
            if n > 0 && skip(&rest[n..]).starts_with(b"=") {
                all |= local(&rest[..n]);
            }
        }
        all
    };
    tags(b).fold(0, |all, tag| all | of(tag))
}

/// `form_keys_hit`: every `[…]` in the name of a field.
fn key_names(name: &[u8]) -> u8 {
    let (mut all, mut rest) = (0, name);
    while let Some(i) = memchr::memchr(b'[', rest) {
        rest = &rest[i + 1..];
        let Some(n) = memchr::memchr(b']', rest) else {
            break;
        };
        all |= mark(&rest[..n]);
        rest = &rest[n + 1..];
    }
    all
}

fn digits(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_digit()).count()
}

/// `is_rest_path`: `/rest/`, and `/V<n>/` behind it.
fn is_rest(path: &[u8]) -> bool {
    let Some(i) = path.windows(6).position(|w| w.eq_ignore_ascii_case(b"/rest/")) else {
        return false;
    };
    let rest = &path[i + 5..];
    memchr::memchr_iter(b'/', rest).any(|i| match &rest[i + 1..] {
        [b'v' | b'V', n @ ..] => digits(n) > 0 && n.get(digits(n)) == Some(&b'/'),
        _ => false,
    })
}

/// In lowercase, and of `/`s in a row one.
fn plain(path: &[u8]) -> Vec<u8> {
    let mut path = path.to_ascii_lowercase();
    path.dedup_by(|a, b| *a == b'/' && *b == b'/');
    path
}

/// `is_soap_path`
fn is_soap(path: &[u8]) -> bool {
    path.windows(4).any(|w| w.eq_ignore_ascii_case(b"soap")) && {
        let path = plain(path);
        path.ends_with(b"/soap") || has(&path, "/soap/")
    }
}

/// `cart_save_route`: whether a REST path saves a cart, and then whether a guest or a
/// customer may.
fn saves_cart(path: &[u8], put: bool) -> Option<bool> {
    if !is_rest(path) {
        return None;
    }
    let path = plain(path);
    let path = path.strip_suffix(b"/").unwrap_or(&path);
    let parts: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    let version = |s: &[u8]| s.strip_prefix(b"v").is_some_and(|n| !n.is_empty() && digits(n) == n.len());
    let word = |s: &[u8]| !s.is_empty() && s.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-');
    // …/v<n>/<cart>/<id>/items: where that is the path's end first
    let items = |i: usize| match parts.get(i..i + 4) {
        Some([v, cart, id, b"items"]) => i > 0 && version(v) && word(cart) && !id.is_empty(),
        _ => false,
    };
    let last = parts.len().checked_sub(4).filter(|&i| items(i));
    if let Some(i) = last.or_else(|| (0..parts.len()).find(|&i| items(i))) {
        match parts[i + 1] {
            b"guest-carts" => return Some(true),
            b"carts" => return Some(parts[i + 2] == b"mine"),
            _ => {}
        }
    }
    match parts[..] {
        [_, .., v, b"carts", id] if put && version(v) && !id.is_empty() => Some(id == b"mine"),
        _ => None,
    }
}

/// `polyshell_ctx`: a call of Magento's web API.
pub(crate) struct Call {
    soap: bool,
    /// REST: whether it saves a cart, and a guest or a customer may.
    cart: Option<bool>,
    /// SOAP: whether it names its services, and a cart's among them.
    services: Option<bool>,
    media: Vec<u8>,
    write: bool,
    /// the names in it
    names: u8,
}

impl Call {
    fn new(r: &Req) -> Option<Call> {
        let path = r.sent_path();
        let raw = r.q.raw_uri.map(|p| &p[..memchr::memchr2(b'?', b'#', p).unwrap_or(p.len())]);
        let any = |of: fn(&[u8]) -> bool| of(path) || raw.is_some_and(of);
        if !r.pay(4 * (path.len() + raw.map_or(0, <[u8]>::len))) {
            return None;
        }
        let soap = !any(is_rest);
        if soap && !any(is_soap) {
            return None;
        }
        let write = writes(r);
        if !soap && !write {
            return None;
        }
        let put = r.q.method.eq_ignore_ascii_case(b"put");
        let carts = [raw, Some(path)].into_iter().flatten().filter_map(|p| saves_cart(p, put));
        let media = r.media();
        let mut names = 0;
        // a type can say both
        if (soap || has(&media, "xml")) && r.pay(4 * r.body().len()) {
            names |= xml_names(r.body());
        }
        if has(&media, "json") && r.pay(4 * r.body().len()) {
            names |= json_names(r.body());
        }
        r.each(|f| names |= key_names(&f.name));
        let mut services = None;
        if soap {
            r.field("services").for_each(|(_, v)| {
                let v = v.to_ascii_lowercase();
                let cart = has(&v, "cartitemrepository") || has(&v, "cartrepository");
                services = Some(cart || services == Some(true));
            });
        }
        Some(Call {
            soap,
            cart: carts.fold(None, |all: Option<bool>, one| Some(one || all == Some(true))).filter(|_| !soap),
            services,
            media,
            write,
            names,
        })
    }

    fn saves_cart(&self) -> bool {
        self.cart.is_some() || self.services == Some(true)
    }

    fn json(&self) -> bool {
        has(&self.media, "json")
    }

    fn xml(&self) -> bool {
        has(&self.media, "xml")
    }

    fn holds(&self, names: u8) -> bool {
        self.names & names == names
    }
}

fn writes(r: &Req) -> bool {
    [&b"post"[..], b"put", b"patch"].iter().any(|m| r.q.method.eq_ignore_ascii_case(m))
}

/// A body the rules have no word on: not read, or asked about in a second call.
fn no_body(r: &Req) -> bool {
    r.q.body_unread || r.q.body_deferred
}

fn call<'r>(r: &'r Req) -> Option<&'r Call> {
    r.texts.call(|| Call::new(r))
}

/// 10027, `detect_cve_magento_polyshell`: a file in an item of a cart.
pub fn cart_file(r: &Req) -> Option<Said> {
    let c = call(r).filter(|c| c.write)?;
    (c.saves_cart() && c.holds(FILE)).then(|| Said::tag("FILE_INFO"))
}

/// `xml_enc_ascii_compatible`: an encoding whose names are read here as libxml reads them.
fn readable(enc: &[u8]) -> bool {
    const ALL: [&[u8]; 16] = [
        b"utf-8", b"utf8", b"us-ascii", b"ascii", b"shift_jis", b"sjis", b"windows-31j", b"euc-jp", b"euc-kr", b"gbk",
        b"gb2312", b"gb18030", b"big5", b"tis-620", b"windows-874", b"macintosh",
    ];
    let page = |n: &[u8]| n.len() == 4 && n.starts_with(b"12") && n[2..].iter().all(u8::is_ascii_digit);
    let iso = |s: &[u8]| s.starts_with(b"8859") || s.starts_with(b"-8859") || s.starts_with(b"_8859");
    ALL.contains(&enc)
        || enc.strip_prefix(b"iso").is_some_and(iso)
        || enc.starts_with(b"latin")
        || enc.starts_with(b"koi8")
        || enc.strip_prefix(b"windows").is_some_and(|n| page(n.strip_prefix(b"-").unwrap_or(n)))
        || enc.strip_prefix(b"cp").is_some_and(page)
}

/// The encoding an XML declaration at its start names.
fn encoding(b: &[u8]) -> Option<Vec<u8>> {
    let b = skip(b);
    if !b.get(..5).is_some_and(|s| s.eq_ignore_ascii_case(b"<?xml")) {
        return None;
    }
    let decl = b[..find(&b[5..], b"?>")? + 7].to_ascii_lowercase();
    let value = |i: usize| {
        let v = skip(skip(&decl[i + 8..]).strip_prefix(b"=")?);
        let v = v.strip_prefix(b"\"").or(v.strip_prefix(b"'"))?;
        Some(v[..memchr::memchr2(b'"', b'\'', v).unwrap_or(v.len())].to_vec())
    };
    let enc = find_iter(&decl, b"encoding").find_map(value);
    enc
}

/// `<!%s*entity`, in any case.
fn declares_entity(b: &[u8]) -> bool {
    find_iter(b, b"<!").any(|i| skip(&b[i + 2..]).get(..6).is_some_and(|s| s.eq_ignore_ascii_case(b"entity")))
}

/// `xsi:type="…:Map"`, whose keys are text.
fn types_map(b: &[u8]) -> bool {
    let of = |tag: &[u8]| {
        memchr::memchr_iter(b':', tag).any(|i| {
            let rest = &tag[i + 1..];
            let value = || {
                let v = skip(skip(&rest[4..]).strip_prefix(b"=")?);
                let v = v.strip_prefix(b"\"").or(v.strip_prefix(b"'"))?;
                let v = &v[..memchr::memchr2(b'"', b'\'', v)?];
                Some(v[..v.iter().rposition(|&c| !lua_space(c))? + 1].to_ascii_lowercase())
            };
            rest.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"type")) && value().is_some_and(|v| v.ends_with(b"map"))
        })
    };
    tags(b).any(of)
}

/// 10028, `detect_cve_magento_polyshell_unseen`: a cart 10027 could not read; and
/// `detect_cve_magento_polyshell_elsewhere`: the same names in a call that saves none.
pub fn cart_unseen(r: &Req) -> Option<Said> {
    if no_body(r) {
        return None;
    }
    let c = call(r)?;
    if let Some(tag) = unseen(r, c) {
        return said(tag);
    }
    (c.write && !c.saves_cart() && c.holds(FILE)).then(|| Said::tag("FILE_INFO_ELSEWHERE"))
}

fn unseen(r: &Req, c: &Call) -> Option<&'static str> {
    // the services may stand in a form's body, behind what was read of it
    let maybe = c.soap && c.services.is_none();
    if !c.saves_cart() && !maybe {
        return None;
    }
    let b = r.body();
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    // of blanks alone the last, as the Lua's pattern has it
    let lead = skip(b).first().or(b.last()).copied();
    if maybe && lead != Some(b'<') {
        return None;
    }
    let xml = c.soap || c.xml();
    if c.write && !b.is_empty() && c.saves_cart() && (xml || c.json()) {
        if !r.pay(4 * b.len()) {
            return None;
        }
        if b.contains(&0) {
            return Some("UNREADABLE");
        }
        if xml {
            if lead != Some(b'<') || encoding(b).is_some_and(|e| !readable(&e)) {
                return Some("UNREADABLE");
            }
            if declares_entity(b) {
                return Some("XML_ENTITY");
            }
            if c.soap && types_map(b) {
                return Some("UNREADABLE");
            }
        }
    }
    let cut = match c.write {
        true => r.body_cut(),
        false => r.body().is_empty() && (r.length().is_some_and(|n| n > 0) || !r.header("transfer-encoding").is_empty()),
    };
    let hit = match c.soap {
        true => c.services == Some(true) || maybe && c.media == b"application/x-www-form-urlencoded",
        false => c.holds(OPTIONS) || c.cart == Some(true),
    };
    (cut && hit).then_some("OVERSIZE")
}

/// `cosmic_xml_tag`, of a text in lowercase: an entity, or a document type from elsewhere.
fn outside(t: &[u8]) -> Option<&'static str> {
    if find(t, b"<!entity").is_some() {
        return Some("XML_ENTITY");
    }
    // the end of the name that was read last
    let mut end = 0;
    let blanks = |i: usize| t.len() - skip(&t[i..]).len();
    let quote = |i: usize| matches!(t.get(i), Some(b'"' | b'\''));
    let quoted = |i: usize| t[i..].iter().position(|c| b"\"'".contains(c)).map(|n| i + n);
    let hit = find_iter(t, b"<!doctype").any(|i| {
        let name = blanks(i + 9);
        if name < end {
            return false;
        }
        let stop = |c: &u8| lua_space(*c) || matches!(c, b'[' | b'>');
        end = t[name..].iter().position(stop).map_or(t.len(), |n| name + n);
        let id = blanks(end);
        if end == name || id == end {
            return false;
        }
        if t[id..].starts_with(b"system") {
            return t.get(id + 6).is_some_and(|&c| lua_space(c) || c == b'"' || c == b'\'');
        }
        // PUBLIC "…" "…"
        let system = || {
            let public = blanks(id + 6);
            let close = if quote(public) { quoted(public + 1)? } else { return None };
            let open = blanks(close + 1);
            quote(open).then(|| &t[open + 1..])
        };
        let w3 = |s: &[u8]| {
            let s = s.strip_prefix(b"http").map(|s| s.strip_prefix(b"s").unwrap_or(s));
            s.is_some_and(|s| s.starts_with(b"://www.w3.org/"))
        };
        t[id..].starts_with(b"public") && system().is_some_and(|s| !w3(s))
    });
    hit.then_some("XML_DTD")
}

/// Each `from` of it as `to`, once from left to right.
fn replace(s: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut at = 0;
    for i in find_iter(s, from) {
        out.extend(&s[at..i]);
        out.extend(to);
        at = i + from.len();
    }
    out.extend(&s[at..]);
    out
}

/// `\` and one of these, behind `lead`, as a space.
fn blanked(s: &[u8], lead: &[u8], one_of: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut at = 0;
    for i in find_iter(s, lead) {
        if i >= at && s.get(i + lead.len()).is_some_and(|c| one_of.contains(c)) {
            out.extend(&s[at..i]);
            out.push(b' ');
            at = i + lead.len() + 1;
        }
    }
    out.extend(&s[at..]);
    out
}

/// `&#…;` of an ASCII character as that, in lowercase text.
fn references(s: &[u8], open: &[u8], base: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut at = 0;
    for i in find_iter(s, open) {
        let v = &s[i + open.len()..];
        let n = v.iter().take_while(|c| (**c as char).is_digit(base)).count();
        let add = |n: u32, c: &u8| (n * base + (*c as char).to_digit(base).unwrap_or(0)).min(128);
        let c = v[..n].iter().fold(0, add);
        if n > 0 && v.get(n) == Some(&b';') && (1..128).contains(&c) {
            out.extend(&s[at..i]);
            out.push(c as u8);
            at = i + open.len() + n + 1;
        }
    }
    out.extend(&s[at..]);
    out
}

/// 10038, `detect_cve_magento_cosmicsting`: an object built out of XML, or XML with a
/// document from elsewhere.
pub fn nested_xml(r: &Req) -> Option<Said> {
    if no_body(r) {
        return None;
    }
    let c = call(r)?;
    if c.holds(SOURCE_DATA) {
        return said("SOURCE_DATA");
    }
    let b = r.body();
    if c.soap || b.is_empty() {
        return None;
    }
    let tag = if c.json() {
        let wide = find(b, b"\\u0000").is_some();
        let opens = wide || b.contains(&b'<') || find_iter(b, b"\\u003").any(|i| matches!(b.get(i + 5), Some(b'c' | b'C')));
        if opens && r.pay(16 * b.len()) {
            // as the XML parser is given a value
            let mut t = json_unescape_ascii(b);
            t.make_ascii_lowercase();
            let t = blanked(&blanked(&replace(&t, b"\\\"", b"\""), b"\\", b"nrt"), b"\\u000", b"9ad");
            outside(&t).or_else(|| {
                let narrow = replace(&t, b"\\u0000", b"");
                (narrow.len() < t.len() && find(&narrow, b"<!").is_some()).then_some("XML_DTD")
            })
        } else {
            None
        }
    } else if c.xml() && (find(b, b"<!").is_some() || b.contains(&b'&')) && r.pay(16 * b.len()) {
        let mut t = references(&references(&b.to_ascii_lowercase(), b"&#x", 16), b"&#", 10);
        for (name, c) in [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&amp;", "&")] {
            t = replace(&t, name.as_bytes(), c.as_bytes());
        }
        outside(&t)
    } else {
        None
    };
    if let Some(tag) = tag {
        return said(tag);
    }
    let raw = r.q.raw_uri.map_or(r.sent_path(), |p| &p[..memchr::memchr2(b'?', b'#', p).unwrap_or(p.len())]);
    let open = |p: &[u8]| has(p, "/guest-carts/") || has(p, "/carts/mine");
    (c.write && r.body_cut() && (open(r.path()) || open(&raw.to_ascii_lowercase()))).then(|| Said::tag("OVERSIZE"))
}

/// `sessionreaper_route`: the upload of a customer's address.
fn address_upload(r: &Req) -> bool {
    const ROUTE: &[u8] = b"/customer/address_file/upload";
    let behind = find(r.path(), ROUTE).map(|i| &r.path()[i + ROUTE.len()..]);
    matches!(behind, Some([] | [b'/', ..]))
}

/// `sessionreaper_stored_name`: whether Magento keeps a file under a name PHP's sessions
/// are kept by.
fn session_file(name: &[u8]) -> bool {
    let name = &name[memchr::memrchr2(b'/', b'\\', name).map_or(0, |i| i + 1)..];
    // each run of other characters is one `_`
    name.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"sess"))
        && name.get(4).is_some_and(|c| !(c.is_ascii_alphanumeric() || b".-".contains(c)))
}

/// `sessionreaper_object`: the start of a PHP object, of any length PHP takes.
fn object(s: &[u8]) -> bool {
    let s = s.to_ascii_lowercase();
    let starts = |lead: &str, sign: bool, end: &[u8]| {
        find_iter(&s, lead).any(|i| {
            let n = &s[i + lead.len()..];
            let n = if sign { n.strip_prefix(b"+").unwrap_or(n) } else { n };
            digits(n) > 0 && n[digits(n)..].starts_with(end)
        })
    };
    ["o:", "c:"].iter().any(|l| starts(l, true, b":\"")) || ["o%3a", "c%3a"].iter().any(|l| starts(l, false, b"%3a%22"))
}

/// `detect_cve_magento_sessionreaper`: the file it uploads.
fn session_upload(r: &Req) -> Option<&'static str> {
    r.texts.session(|| uploaded_session(r))
}

fn uploaded_session(r: &Req) -> Option<&'static str> {
    if no_body(r) || !r.is_post() || r.media() != b"multipart/form-data" {
        return None;
    }
    let route = address_upload(r);
    if r.body().is_empty() {
        return (route && r.body_cut()).then_some("OVERSIZE");
    }
    let mut objected = false;
    for p in &r.parts()?.parts {
        let Some(name) = &p.filename else {
            continue;
        };
        let session = session_file(name);
        if route && session {
            return Some("SESSION_FILE");
        }
        // parts can stand inside one another
        if (session || route && !objected) && r.pay(6 * p.at.len()) && object(&r.body()[p.at.clone()]) {
            if !route {
                return Some("OTHER_ROUTE");
            }
            objected = true;
        }
    }
    match () {
        _ if !route => None,
        _ if r.body_cut() => Some("OVERSIZE"),
        _ => objected.then_some("SESSION_OBJECT"),
    }
}

/// 10039: a session's file on the route that keeps it.
pub fn session_kept(r: &Req) -> Option<Said> {
    session_upload(r).filter(|t| matches!(*t, "SESSION_FILE" | "OVERSIZE")).map(Said::tag)
}

/// 10040: one anywhere else.
pub fn session_elsewhere(r: &Req) -> Option<Said> {
    session_upload(r).filter(|t| *t == "OTHER_ROUTE").map(Said::tag)
}

/// 10041: an object on that route; or `detect_cve_magento_sessionreaper_api`, the call that
/// has PHP read one.
pub fn session_object(r: &Req) -> Option<Said> {
    match session_upload(r) {
        Some("SESSION_FILE" | "OVERSIZE") => None,
        Some("SESSION_OBJECT") => said("SESSION_OBJECT"),
        _ if no_body(r) => None,
        _ => call(r)?.holds(SESSION_CONFIG).then(|| Said::tag("SESSION_CONFIG")),
    }
}
