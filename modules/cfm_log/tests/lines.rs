//! The line of made-up requests is the one that CFM's Lua made of them, while there was one.
use cfm_log::{line, Request};
use std::collections::BTreeMap;

type Lines = Vec<(Vec<u8>, Vec<u8>)>;

#[derive(Default, Clone)]
struct Req {
    vars: BTreeMap<&'static str, Vec<u8>>,
    headers: Lines,
    answer: Lines,
    args: Vec<u8>,
    body: Option<Vec<u8>>,
    unstorable: Option<Vec<u8>>,
}

impl Request for Req {
    fn var(&self, name: &str) -> Option<&[u8]> {
        self.vars.get(name).map(|v| &v[..])
    }
    fn headers(&self) -> Vec<(&[u8], &[u8])> {
        self.headers.iter().map(|h| (&h.0[..], &h.1[..])).collect()
    }
    fn set_cookies(&self) -> Vec<&[u8]> {
        self.answer.iter().filter(|h| h.0 == b"Set-Cookie").map(|h| &h.1[..]).collect()
    }
    fn location(&self) -> Option<&[u8]> {
        self.answer.iter().find(|h| h.0 == b"Location").map(|h| &h.1[..])
    }
    fn args(&self) -> &[u8] {
        &self.args
    }
    fn body(&self, most: usize) -> Option<Vec<u8>> {
        self.body.clone().filter(|b| b.len() <= most)
    }
    fn unstorable(&self) -> Option<&[u8]> {
        self.unstorable.as_deref()
    }
}

impl std::fmt::Debug for Req {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.vars.iter().try_for_each(|(k, v)| writeln!(f, "  {k}={}", v.escape_ascii()))?;
        for (what, l) in [("sent", &self.headers), ("answer", &self.answer)] {
            l.iter().take(20).try_for_each(|(k, v)| writeln!(f, "  {what} {}: {}", k.escape_ascii(), v.escape_ascii()))?;
        }
        let some = |v: &Option<Vec<u8>>| v.as_ref().map(|v| v[..v.len().min(400)].escape_ascii().to_string());
        writeln!(f, "  args={} body={:?} unstorable={:?}", self.args.escape_ascii(), some(&self.body), some(&self.unstorable))
    }
}

struct Gen(u64);

impl Gen {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn one(&mut self, of: &[&str]) -> Vec<u8> {
        of[self.next(of.len())].as_bytes().to_vec()
    }
    /// Up to `n` pieces, now and then with a byte of any kind.
    fn glue(&mut self, of: &[&str], n: usize) -> Vec<u8> {
        let mut v = Vec::new();
        for _ in 0..self.next(n + 1) {
            v.extend(self.one(of));
            if self.next(40) == 0 {
                v.push(self.next(253) as u8 + 3); // (1 and 2 are the twin's own)
            }
        }
        v
    }
}

const PATHS: &[&str] = &[
    "/wp-login.php", "/wp-l%6Fgin.php", "/admin/login", "/administrator/index.php", "/user/login", "/xmlrpc.php", "/phpMyAdmin/", "/login",
    "/admin/index.php", "/wp-admin/admin-ajax.php", "/wp-admin/admin%2Dajax.php", "/my-account/", "/Contact", "/contact-us", "/εγγραφή/",
    "/%CE%B5%CE%B3%CE%B3%CF%81%CE%B1%CF%86", "/a+b", "/%zz", "/x", "/", "#frag", "/authadmin", "/sendmail.php", "%", "%4", "/reg%49ster",
];
const QUERY: &[&str] = &[
    "?", "&", "action=", "ACTION=", "act%69on=", "lostpassword", "log%69n", "wpforms_submit", "nf_ajax_submit", "a=1", "=", "na=s", "#", "action",
    "redirect_to=/wp-login.php", "+", "%20", "confirm admin", "action[]=x", "abcdefghijklmnopqrstuvwxyz", "Password", "?x", "tnp", ";",
];
const URLS: &[&str] = &[
    "https:", "http:", "HTTP:", "//", "/", "\\", "\\\\", "a.test", "A.test:443", "u@a.test", "www.a.test", ":80", ":", "/wp-admin/", "?login=failed",
    "?a=1", "#x", "/my account/;=,", "%20", "1http:", "h+t.p-s:", "?", "@", "é",
];
const COOKIES: &[&str] = &[
    "wordpress_logged_in_abc=", "wordpress_logged_in_x=", "admin%7C1800000000%7Ctokentoken", "; path=/", " ", "+", "deleted", "wordpress_test_cookie=",
    "wordpress_test_cookie ", "=", "a b=", "PHPSESSID=", "cfm_x=1;", "x", ";", "\t", "aVeryLongNameOfACookieThatGoesOnAndOnPastFortyEightCharacters=", "é=",
];
const FIELDS: &[&str] = &[
    "email", "LOG", "pwd", "action", "your-email", "your.name", "ne", "nn", "log[]", "message", "register", "woocommerce-register-nonce", "x", "user_login",
    "a[email]", "action[]", " subject", "p%77d", "action%00",
];
const VALUES: &[&str] = &["1", "wpforms_submit", "nf_ajax_submit", "wpforms%5Fsubmit", "a b", "", "heartbeat"];

fn body(g: &mut Gen, multipart: bool) -> Vec<u8> {
    let mut b = Vec::new();
    for _ in 0..g.next(5) {
        let (n, v) = (g.one(FIELDS), g.one(VALUES));
        if multipart {
            let file: &[u8] = if g.next(5) == 0 { b"; filename=\"f\"" } else { b"" };
            b.extend([b"--b\r\nContent-Disposition: form-data; name=\"", &n[..], b"\"", file, b"\r\n\r\n", &v[..], b"\r\n"].concat());
        } else {
            b.extend([&n[..], b"=", &v[..], b"&"].concat());
        }
    }
    if multipart {
        b.extend(b"--b--\r\n");
    }
    if g.next(60) == 0 {
        b.resize(65530 + g.next(12), b'x');
    }
    b
}

fn made_up(g: &mut Gen) -> Req {
    let mut r = Req::default();
    let mut set = |g: &mut Gen, name: &'static str, often: usize, of: &[&str]| {
        if g.next(10) < often {
            let v = g.one(of);
            r.vars.insert(name, v);
        }
    };
    set(g, "msec", 10, &["1798587122.317"]);
    set(g, "remote_addr", 10, &["192.0.2.1", "2001:db8::1"]);
    set(g, "realip_remote_addr", 9, &["192.0.2.1", "192.0.2.1", "192.0.2.1", "2001:db8::1", ""]);
    set(g, "host", 10, &["a.test", "www.a.test", ""]);
    set(g, "scheme", 10, &["http", "https"]);
    set(g, "cf_xfp", 3, &["http", "https", ""]);
    set(g, "https", 5, &["on", "on", ""]);
    set(g, "server_protocol", 9, &["HTTP/1.1", "HTTP/2.0", "HTTP/3.0"]);
    set(g, "status", 10, &["200", "302", "499"]);
    set(g, "body_bytes_sent", 10, &["0", "4096"]);
    set(g, "request_time", 10, &["0.012"]);
    set(g, "upstream_response_time", 7, &["0.010", "0.010, 0.2", "-"]);
    set(g, "http_referer", 5, &["https://a.test/", "a\tb\r\nc", ""]);
    set(g, "http_user_agent", 8, &["Mozilla/5.0 (X11)", "\t", "é"]);
    set(g, "cfm_upstream", 9, &["cfm_apache", "cfm_apache_micro", "cfm_apache_micro", "cfm_challenge", ""]);
    set(g, "cfm_bypass_ip", 8, &["0", "1", "2"]);
    set(g, "connection_requests", 9, &["1", "1", "1", "2", "0", "1073741825"]);
    set(g, "ssl_session_reused", 6, &["r", ".", ""]);
    set(g, "cfm_ja4", 6, &["t13d1516h2_8daaf6152771_e5627efa2ab1", ""]);
    set(g, "cfm_ja4n", 7, &[
        "t13d1516h2_8daaf6152771_e5627efa2ab1", "q13d0312h3_55b375c5d22e_5a1f323ce56d", "t13d1516H2_8daaf6152771_e5627efa2ab1",
        "t13d1516h2_8Daaf6152771_e5627efa2ab1", "t13d1516h2_8daaf6152771_e5627efa2ab", "x", "",
    ]);
    set(g, "cfm_qtp", 3, &["07_8daaf6152771_e5627efa2ab1", "07_8daaf6152771_E5627efa2ab1", "7", ""]);
    set(g, "cfm_tls_rtt", 5, &["1200/800/40/0", "1200/-/-/-", "1/2/3", "1/-/-/2", "12345678901/1/1/1", "1/2/3/4/5", ""]);
    set(g, "cfm_syn", 5, &[
        "mnwnns/64240/1452/8/123/d", "mstnw/64240/-/-/57/-", "-/1/2/3/4/de", "mx254x3s/1/2/3/4/e", "mx/1/2/3/4/e", "m-/1/2/3/4/e", "m/123456/2/3/4/e",
        "m/1/2/3/4/ed", "m/1/2-/3/4/e", "m/1/2/3/4", "mx2541/1/2/3/4/d", "",
    ]);
    set(g, "cfm_h2fp", 5, &["1:65536;2:0;4:6291456|15663105|0|m,a,s,p|1:0:256", "1:1~|0|0|m,?|", "a|b|c|d", "1;é|0|0|m|", "||||", "1|2,3|0|m|0", ""]);
    set(g, "tcpinfo_rtt", 6, &["1200", "0", "60000001", "123456789", "1.5", ""]);
    set(g, "cfm_cache_wrote", 2, &["1", "2", "3", ""]);
    set(g, "upstream_cache_status", 5, &["HIT", "MISS", "EXPIRED", "BYPASS", "STALE", "UPDATING", "REVALIDATED", "-", ""]);
    set(g, "http_sec_fetch_site", 5, &["none", "same-origin", ""]);
    set(g, "http_sec_fetch_mode", 5, &["navigate"]);
    set(g, "http_sec_fetch_dest", 5, &["document", "document", "image", ""]);
    set(g, "http_sec_ch_ua", 4, &["\"Chromium\""]);
    set(g, "http_sec_ch_ua_platform", 5, &[
        "\"Windows\"", "\"macOS\"", " \"Chrome OS\" ", "\" Linux \"", "Android", "\"\"", "iOS", "\"Unknown\"", "a very long platform name past the limit", "",
    ]);
    set(g, "http_accept_language", 6, &["el-GR,el;q=0.9", " en", "EN;q=1", "eng", "e", "*", "el.x", "el\t", "", "el1"]);
    set(g, "http_accept", 7, &["text/html,*/*", "*/*", "*/* ", "TEXT/HTML", "image/webp", ""]);
    set(g, "http_cf_visitor", 4, &["{\"scheme\":\"https\"}", "{\"scheme\":\"http\"}", ""]);
    set(g, "request_method", 10, &["GET", "POST", "POST", "POST", "HEAD", "post"]);
    if g.next(2) == 0 {
        let names = ["cookie:", "accept:", "host:", "user-agent:", "x-cfm-tls:", "sec-fetch-user:", ":", "pragma:", "a:"];
        let mut v = g.glue(&names, 8);
        if g.next(20) == 0 {
            v = b"a:b:host:".repeat(60);
        }
        r.vars.insert("cfm_hdr_names", v);
    }
    if g.next(2) == 0 {
        let v = match g.next(30) {
            0 => b"a=1;".repeat(120),
            1 => [&b"x".repeat(8190)[..], b"=1;b=2"].concat(),
            _ => g.glue(&["a=1", ";", " ", "cfm_clearance=x", "b", "=", "wp=2; ", "\t", " cfm=3;"], 9),
        };
        r.vars.insert("http_cookie", v);
    }
    if g.next(2) == 0 {
        let v = g.glue(&["uncacheable", "auth", "strict", ":", "setcookie", "PHPSESSID", "_", "-", ".", "x y", "clearance", "a-very-long-reason-that-goes-on-"], 5);
        r.vars.insert("cfm_micro_why", v);
    }
    if g.next(3) == 0 {
        r.unstorable = Some(g.glue(&["setcookie:", "not-reported", "PHPSESSID", "_", "cache-control", ":", " ", "a-word-of-more-than-28-characters"], 3));
    }
    if g.next(3) == 0 {
        let v = g.glue(&["Cookie", "Accept-Encoding", ", ", "user-agent"], 4);
        r.vars.insert("upstream_http_vary", v);
    }
    let mut uri = g.glue(PATHS, 2);
    uri.extend(g.glue(QUERY, 7));
    r.args = match (g.next(8), uri.iter().position(|&c| c == b'?')) {
        (0, _) => g.glue(QUERY, 5),
        (_, Some(i)) => uri[i + 1..].to_vec(),
        _ => vec![],
    };
    if g.next(60) == 0 {
        // about as many as the Lua reads, with some that it does not count
        r.args = [&b"&".repeat(g.next(1200))[..], &b"a=1&".repeat(996 + g.next(6)), b"=2&action=register&", &r.args].concat();
    }
    r.vars.insert("request_uri", uri);
    if g.next(3) > 0 {
        r.vars.insert("upstream_http_location", g.glue(URLS, 6));
    }
    if g.next(3) == 0 {
        r.answer.push((b"Location".to_vec(), g.glue(URLS, 6)));
    }
    for _ in 0..g.next(4) * g.next(4) {
        r.answer.push((b"Set-Cookie".to_vec(), g.glue(COOKIES, 5)));
    }
    let multipart = g.next(2) == 0;
    if g.next(5) > 0 {
        let form = ["application/x-www-form-urlencoded", "Application/X-www-form-urlencoded; charset=UTF-8", "application/json", " application/ld+JSON;x"];
        let v = if multipart { b"multipart/form-data; boundary=b".to_vec() } else { g.one(&form) };
        r.headers.push((g.one(&["Content-Type", "content-type"]), v));
    }
    if g.next(4) == 0 {
        r.headers.push((b"X-Requested-With".to_vec(), g.one(&["XMLHttpRequest", ""])));
    }
    if g.next(3) == 0 {
        r.headers.push((b"Sec-Fetch-Mode".to_vec(), g.one(&["navigate", "Navigate", "cors", ""])));
    }
    if g.next(6) == 0 {
        // one again, whose first line counts
        let v = [&b"multipart/form-data; boundary=c"[..], b"application/json", b"navigate", b"cors"][g.next(4)].to_vec();
        r.headers.push((g.one(&["Content-Type", "X-Requested-With", "sec-fetch-mode"]), v));
    }
    if g.next(80) == 0 {
        for _ in 0..996 + g.next(5) {
            r.headers.push((b"a".to_vec(), b"1".to_vec()));
        }
    }
    if g.next(5) > 0 {
        r.body = Some(body(g, multipart));
    }
    r
}

/// Any 64 bits of a hundred lines (FNV-1a).
fn sum(lines: &[Vec<u8>]) -> u64 {
    lines.iter().flatten().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3))
}

/// 40,000 requests made of the pieces the line looks for: each line as CFM's `log-cfm.lua` made it, on 2026-12-30, its last day.
/// `tests/lines.txt` has the first 300 whole, `tests/sums.txt` a number for each hundred. A line that is to be another from
/// now on is recorded with `CFM_LOG_RECORD=1`; look at what that changes in `lines.txt` first.
#[test]
fn as_the_lua_did() {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let mut seen = [0; 4];
    let made = |r: &Req| {
        let mut l = Vec::new();
        let tls = line(r, &mut l);
        (l, tls)
    };
    let mut lines = Vec::new();
    for _ in 0..40_000 {
        let (l, tls) = made(&made_up(&mut g));
        for (i, c) in l.split(|&c| c == b'\t').skip(14).enumerate() {
            seen[i] += usize::from(c != b"-");
        }
        seen[3] += usize::from(tls.is_some_and(|t| t.ja4));
        lines.push(l);
    }
    assert!(seen.iter().all(|&s| s > 300), "{seen:?} with a login's, a form's, the readings' column, a fingerprint");
    let first = lines[..300].concat();
    let sums: String = lines.chunks(100).map(|c| format!("{:016x}\n", sum(c))).collect();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/");
    if std::env::var("CFM_LOG_RECORD").is_ok() {
        std::fs::write(format!("{dir}lines.txt"), &first).unwrap();
        std::fs::write(format!("{dir}sums.txt"), &sums).unwrap();
    }
    let want = std::fs::read(format!("{dir}lines.txt")).unwrap();
    for (i, (a, b)) in first.split(|&c| c == b'\n').zip(want.split(|&c| c == b'\n')).enumerate() {
        assert!(a == b, "line {}\nis  {}\nwas {}", i + 1, a.escape_ascii(), b.escape_ascii());
    }
    assert_eq!(first.len(), want.len());
    let want = std::fs::read_to_string(format!("{dir}sums.txt")).unwrap();
    for (i, (a, b)) in sums.lines().zip(want.lines()).enumerate() {
        assert!(a == b, "one of the lines {} to {} is another than it was", i * 100 + 1, i * 100 + 100);
    }
    assert_eq!(sums.len(), want.len());
}
