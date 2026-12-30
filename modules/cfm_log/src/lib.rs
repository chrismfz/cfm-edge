//! The line the edge reports of each request to CFM's daemon (NATIVE-LOG.md): what CFM's `log-cfm.lua`
//! makes, byte for byte. That file says what each column and key is for, and why; this says how it is read.
//!
//! 14 columns, then the login's (15), the form's (16) and the readings' (17), each `-` where only a later one is
//! there: TAB between them, a LF at the end. The daemon reads it (CFM's `internal/webdetector/engine.go`
//! `parseTSVCols`, `ingest_ext.go`).

mod auth;
mod ext;
mod form;

/// What the line is made of. A name that nginx does not know, or that has no value, is `None`.
pub trait Request {
    /// nginx's variable of this name.
    fn var(&self, name: &str) -> Option<&[u8]>;
    /// The request's headers, a line each, in order.
    fn headers(&self) -> Vec<(&[u8], &[u8])>;
    /// The answer's `Set-Cookie` lines, in order.
    fn set_cookies(&self) -> Vec<&[u8]>;
    /// The answer's first `Location`, where it still has one.
    fn location(&self) -> Option<&[u8]>;
    /// The query as the request has it now.
    fn args(&self) -> &[u8];
    /// The body, where all of it is in memory; not asked for one of more than `most` bytes.
    fn body(&self, most: usize) -> Option<Vec<u8>>;
    /// CFM's word on a page that could not be stored (`cfm_cache.lua`, `ngx.ctx.cfm_micro_unstorable`).
    fn unstorable(&self) -> Option<&[u8]>;
}

/// How long a header's list CFM's Lua reads.
pub const HEADERS: usize = 1000;

fn some<'a>(r: &'a dyn Request, name: &str) -> Option<&'a [u8]> {
    r.var(name).filter(|v| !v.is_empty())
}

fn dashed(out: &mut Vec<u8>, v: Option<&[u8]>) {
    out.extend_from_slice(v.unwrap_or(b"-"));
}

/// A client's own bytes: nothing in them may end a column.
fn clean(out: &mut Vec<u8>, v: &[u8]) {
    out.extend(v.iter().map(|&c| if matches!(c, b'\t' | b'\r' | b'\n') { b' ' } else { c }));
}

/// The line of `r`, at the end of `out`.
pub fn line(r: &dyn Request, out: &mut Vec<u8>) {
    let columns = [
        "msec", "remote_addr", "host", "request_method", "request_uri", "server_protocol", "status", "body_bytes_sent",
        "request_time", "upstream_response_time", "http_referer", "http_user_agent", "cfm_upstream", "cfm_bypass_ip",
    ];
    for (i, name) in columns.into_iter().enumerate() {
        if i > 0 {
            out.push(b'\t');
        }
        match name {
            "request_uri" | "http_referer" | "http_user_agent" => clean(out, r.var(name).unwrap_or(b"")),
            _ => dashed(out, some(r, name)),
        }
    }
    let more = [auth::column(r), form::column(r), ext::column(r)];
    let last = more.iter().rposition(Option::is_some).map_or(0, |i| i + 1);
    for v in &more[..last] {
        out.push(b'\t');
        clean(out, v.as_deref().unwrap_or(b"-"));
    }
    out.push(b'\n');
}

/// The path of a request line, decoded once (what Apache does), in lowercase.
fn path(uri: &[u8]) -> Vec<u8> {
    let raw = &uri[..uri.iter().position(|c| b"?#".contains(c)).unwrap_or(uri.len())];
    // a `+` is one in a path that has no escape
    let mut p = if raw.contains(&b'%') { cfm_waf::form::decode(raw).into_owned() } else { raw.to_vec() };
    p.make_ascii_lowercase();
    p
}

fn has(s: &[u8], what: &str) -> bool {
    memchr::memmem::find(s, what.as_bytes()).is_some()
}

/// Lua's `%s`, in the C locale.
fn space(c: u8) -> bool {
    matches!(c, b' ' | b'\t'..=b'\r')
}

fn trim_start(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&c| space(c)).count()..]
}

/// Each byte that is neither a letter, a digit nor one of `keep` is a `_`.
fn plain<'a>(s: &'a [u8], keep: &'a [u8]) -> impl Iterator<Item = u8> + 'a {
    s.iter().map(move |&c| if c.is_ascii_alphanumeric() || keep.contains(&c) { c } else { b'_' })
}

const CRC: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut n = 0;
        while n < 8 {
            c = if c & 1 == 1 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
            n += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

fn crc32(parts: &[&[u8]], between: &[u8]) -> u32 {
    let mut c = !0u32;
    let mut feed = |s: &[u8]| {
        for &b in s {
            c = c >> 8 ^ CRC[(c as u8 ^ b) as usize];
        }
    };
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            feed(between);
        }
        feed(p);
    }
    !c
}

/// The names of the columns and keys in which two lines differ, for a count of them: `ts`, `ip`, … , `auth`, `form`, and
/// of the last column `ext.<key>`. Not `trt` where both have one: the kernel is asked for it at each reading, and an ACK
/// between the two changes it.
pub fn differences(a: &[u8], b: &[u8]) -> Vec<String> {
    const NAMES: [&str; 17] = [
        "ts", "ip", "host", "method", "uri", "proto", "status", "bytes", "rt", "urt", "ref", "ua", "up", "bp", "auth", "form", "ext",
    ];
    let split = |l: &[u8]| -> Vec<Vec<u8>> {
        l.strip_suffix(b"\n").unwrap_or(l).split(|&c| c == b'\t').map(<[u8]>::to_vec).collect()
    };
    let (a, b) = (split(a), split(b));
    let mut out = Vec::new();
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        if x == y {
            continue;
        }
        let name = NAMES.get(i).copied().unwrap_or("columns");
        if name != "ext" {
            out.push(name.to_string());
            continue;
        }
        let keys = |v: Option<&Vec<u8>>| -> Vec<(String, Vec<u8>)> {
            let v = v.map_or(&b""[..], |v| v);
            let v = v.strip_prefix(b"{").and_then(|v| v.strip_suffix(b"}")).unwrap_or(v);
            let one = |p: &[u8]| {
                let at = p.iter().position(|&c| c == b':').unwrap_or(p.len());
                (String::from_utf8_lossy(&p[..at]).trim_matches('"').to_string(), p[at..].to_vec())
            };
            v.split(|&c| c == b',').filter(|p| !p.is_empty()).map(one).collect()
        };
        let (x, y) = (keys(x), keys(y));
        let n = out.len();
        let order = |l: &[(String, Vec<u8>)]| l.iter().map(|p| p.0.clone()).collect::<Vec<_>>();
        for (k, v) in x.iter().chain(&y) {
            let same = k == "trt" && x.iter().any(|p| &p.0 == k) && y.iter().any(|p| &p.0 == k)
                || x.iter().any(|p| &p.0 == k && &p.1 == v) && y.iter().any(|p| &p.0 == k && &p.1 == v);
            let name = format!("ext.{k}");
            if !same && !out.contains(&name) {
                out.push(name);
            }
        }
        if out.len() == n && order(&x) != order(&y) {
            out.push("ext".into()); // the same keys in another order
        }
    }
    out
}
