//! `GET /nginx/decision?…`: the question about a request.

use cfm_tables::front::has_script;

/// What the daemon is told of a request. Texts as the client sent them, or as nginx has them; `None`: not known, and not said.
#[derive(Clone, Copy, Debug, Default)]
pub struct Question<'a> {
    pub ip: &'a [u8],
    pub host: &'a [u8],
    /// decoded
    pub path: &'a [u8],
    /// as sent
    pub args: &'a [u8],
    pub method: &'a [u8],
    pub scheme: &'a [u8],
    pub ua: &'a [u8],
    /// two letters, or nothing
    pub country: &'a [u8],
    pub scope: &'a [u8],
    /// the target is the path byte for byte, without a query: the daemon trusts a crawler file's name only then
    pub plain: bool,
    /// it came through a trusted proxy
    pub proxied: bool,
    pub tls: Option<Tls<'a>>,
    pub asn: Asn,
}

/// The client's own handshake, never a proxy's.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tls<'a> {
    /// `$cfm_tls_tuple`, `$cfm_ja4`, `$cfm_ja4n`
    pub tuple: &'a [u8],
    pub ja4: &'a [u8],
    pub ja4n: &'a [u8],
    /// `$cfm_tls_rtt`, `$cfm_syn`
    pub rtt: &'a [u8],
    pub syn: &'a [u8],
}

impl Tls<'_> {
    /// As the daemon is told of it. None: there is none, or too much of it.
    pub fn fingerprint(&self) -> Option<Vec<u8>> {
        let mut fp = self.tuple.to_vec();
        if !self.ja4.is_empty() && !self.ja4n.is_empty() && fp.len() + self.ja4.len() + self.ja4n.len() + 2 <= TUPLE_MAX {
            fp = [&fp, self.ja4, self.ja4n].join(&b'|');
        }
        (!self.tuple.is_empty() && fp.len() <= TUPLE_MAX).then_some(fp)
    }
}

/// The client's network, by cfm-edge's own table.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Asn {
    /// there is no table
    #[default]
    Off,
    /// there is one, and it said nothing
    Unknown,
    /// 0: no record. `build`: the database's; `decides`: the daemon takes it instead of its own
    Is { asn: u32, build: u64, decides: bool },
}

pub(crate) const TUPLE_MAX: usize = 2048;

/// All but letters, digits and `-._~!'()*` as `%XX` (lua-nginx-module's `ngx.escape_uri`).
fn escape(o: &mut Vec<u8>, s: &[u8]) {
    for &c in s {
        if c.is_ascii_alphanumeric() || b"-._~!'()*".contains(&c) {
            o.push(c);
        } else {
            o.extend([b'%', b"0123456789ABCDEF"[usize::from(c >> 4)], b"0123456789ABCDEF"[usize::from(c & 15)]]);
        }
    }
}

fn digits(s: &[u8], most: usize) -> bool {
    !s.is_empty() && s.len() <= most && s.iter().all(u8::is_ascii_digit)
}

/// `rtt/var/min/ms`, the last three numbers or all `-` (cfm-edge's patch 0003).
pub(crate) fn rtt(s: &[u8]) -> bool {
    let f: Vec<&[u8]> = s.split(|&c| c == b'/').collect();
    s.len() <= 64 && f.len() == 4 && digits(f[0], 10) && (f[1..].iter().all(|x| digits(x, 10)) || f[1..].iter().all(|x| *x == b"-"))
}

/// `options/window/mss/scale/ttl/flags` (patch 0004).
pub(crate) fn syn(s: &[u8]) -> bool {
    let f: Vec<&[u8]> = s.split(|&c| c == b'/').collect();
    let &[opts, win, mss, scale, ttl, flags] = &f[..] else { return false };
    let mut o = opts;
    let opts = opts == b"-"
        || !opts.is_empty() && loop {
            match o {
                [] => break true,
                // one it has no letter for, by its number
                [b'x', rest @ ..] => {
                    let n = rest.iter().take(3).take_while(|c| c.is_ascii_digit()).count();
                    if n == 0 {
                        break false;
                    }
                    o = &rest[n..];
                }
                [c, rest @ ..] if b"mstnwz".contains(c) => o = rest,
                _ => break false,
            }
        };
    let or_none = |x: &[u8], most| x == b"-" || digits(x, most);
    s.len() <= 256 && opts && digits(win, 5) && or_none(mss, 5) && or_none(scale, 3) && digits(ttl, 3) && matches!(flags, b"d" | b"e" | b"de" | b"-")
}

const ASSETS: [&[u8]; 20] = [
    b"css", b"js", b"mjs", b"map", b"png", b"jpg", b"jpeg", b"gif", b"webp", b"avif", b"svg", b"ico", b"bmp", b"tiff", b"tif", b"woff", b"woff2", b"ttf",
    b"otf", b"eot",
];

/// A static file by its name, and nothing in the path that a server runs.
fn asset(path: &[u8]) -> bool {
    let ext = path.iter().rposition(|&c| c == b'.').map_or(&[][..], |i| &path[i + 1..]).to_ascii_lowercase();
    ASSETS.contains(&&ext[..]) && !has_script(&path.to_ascii_lowercase())
}

impl Question<'_> {
    /// The request's target.
    pub fn target(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(512 + 2 * (self.path.len() + self.args.len() + self.ua.len()));
        let mut say = |name: &str, v: &[u8]| {
            o.extend(name.as_bytes());
            escape(&mut o, v);
        };
        say("/nginx/decision?ip=", self.ip);
        say("&host=", self.host);
        say("&uri=", self.path);
        say("&qs=", self.args);
        say("&method=", self.method);
        say("&scheme=", self.scheme);
        say("&ua=", self.ua);
        say("&country=", self.country);
        say("&scope=", self.scope);
        if self.plain {
            say("&plain=1", b"");
        }
        if self.proxied {
            say("&px=1", b"");
        }
        if let Some(t) = self.tls.filter(|t| !self.proxied && !t.tuple.is_empty()) {
            if let Some(fp) = t.fingerprint() {
                say("&fp=", &fp);
                if rtt(t.rtt) {
                    say("&rtt=", t.rtt);
                }
                if syn(t.syn) {
                    say("&tcp=", t.syn);
                }
            }
        }
        match self.asn {
            Asn::Off => (),
            Asn::Unknown => say("&asnb=0", b""),
            Asn::Is { asn, build, decides } => {
                say("&asn=", asn.to_string().as_bytes());
                say("&asnb=", build.to_string().as_bytes());
                if decides {
                    say("&asnd=1", b"");
                }
            }
        }
        o
    }

    /// What its answer is kept under: two requests with the same get the same answer. Each part has its length in front, so that no
    /// two parts can pass for others. A site's static files, read without a query, are all one.
    pub fn key(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(128 + self.path.len() + self.args.len());
        let mut put = |s: &[u8]| {
            o.extend((s.len() as u32).to_le_bytes());
            o.extend(s);
        };
        put(self.ip);
        put(self.host);
        put(self.scope);
        put(&[u8::from(self.proxied)]);
        if self.args.is_empty() && matches!(self.method, b"GET" | b"HEAD") && asset(self.path) {
            put(b"static");
            return o;
        }
        put(self.method);
        put(self.scheme);
        put(self.path);
        put(self.args);
        // one that only decodes to another's path is not that one
        put(&[u8::from(self.plain)]);
        o
    }
}

/// The names of the parameters two targets differ in. For the log: none of what a client sent. An `asnb=0` next to a number says
/// that a table was swapped just now, and is no difference.
pub fn differ(a: &[u8], b: &[u8]) -> Vec<String> {
    let parts = |s: &[u8]| -> Vec<(Vec<u8>, Vec<u8>)> {
        let q = s.iter().position(|&c| c == b'?').map_or(&[][..], |i| &s[i + 1..]);
        q.split(|&c| c == b'&')
            .map(|p| {
                let i = p.iter().position(|&c| c == b'=').unwrap_or(p.len());
                (p[..i].to_vec(), p[i..].to_vec())
            })
            .collect()
    };
    let (a, b) = (parts(a), parts(b));
    let of = |l: &[(Vec<u8>, Vec<u8>)], n: &[u8]| l.iter().find(|p| p.0 == n).map(|p| p.1.clone());
    let mut names: Vec<&[u8]> = a.iter().chain(&b).map(|p| &p.0[..]).collect();
    names.sort_unstable();
    names.dedup();
    let swapped = |x: &Option<Vec<u8>>| x.as_deref() == Some(b"=0");
    let mut out = Vec::new();
    for n in names {
        let (x, y) = (of(&a, n), of(&b, n));
        if x != y && !(n == b"asnb" && x.is_some() && y.is_some() && (swapped(&x) || swapped(&y))) {
            out.push(String::from_utf8_lossy(n).chars().filter(char::is_ascii_alphanumeric).take(16).collect());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: Question = Question {
        ip: b"203.0.113.9", host: b"example.gr", path: b"/a b/\xce\xb1.php", args: b"x=1&y=%20", method: b"GET", scheme: b"https", ua: b"Mozilla/5.0 (X; Y)",
        country: b"GR", scope: b"web", plain: false, proxied: false, tls: None, asn: Asn::Off,
    };

    #[test]
    fn the_text() {
        let t = |q: Question| String::from_utf8(q.target()).unwrap();
        let base = "/nginx/decision?ip=203.0.113.9&host=example.gr&uri=%2Fa%20b%2F%CE%B1.php&qs=x%3D1%26y%3D%2520&method=GET&scheme=https&ua=Mozilla%2F5.0%20(X%3B%20Y)&country=GR&scope=web";
        assert_eq!(t(Q), base);
        let tls = Tls { tuple: b"1|TLSv1.3|A", ja4: b"t13", ja4n: b"n13", rtt: b"10/2/9/3", syn: b"mstnw/64240/1460/8/52/d" };
        let q = Question { plain: true, tls: Some(tls), asn: Asn::Is { asn: 6799, build: 17, decides: true }, ..Q };
        assert_eq!(t(q), format!("{base}&plain=1&fp=1%7CTLSv1.3%7CA%7Ct13%7Cn13&rtt=10%2F2%2F9%2F3&tcp=mstnw%2F64240%2F1460%2F8%2F52%2Fd&asn=6799&asnb=17&asnd=1"));
        // through a proxy the handshake is not the client's
        assert_eq!(t(Question { proxied: true, asn: Asn::Unknown, ..q }), format!("{base}&plain=1&px=1&asnb=0"));
        // half a JA4 is none; nor is what is not of its form said
        let q = Question { tls: Some(Tls { ja4n: b"", rtt: b"1/2", syn: b"q/1/1/1/1/d", ..tls }), ..Q };
        assert_eq!(t(q), format!("{base}&fp=1%7CTLSv1.3%7CA"));
        let long = [b'a'; 2049];
        assert_eq!(t(Question { tls: Some(Tls { tuple: &long, ..tls }), ..Q }), base);
        assert_eq!(t(Question { tls: Some(Tls { tuple: &long[..2045], ..tls }), ..Q }).matches("%7Ct13").count(), 0);
    }

    #[test]
    fn readings() {
        for (s, ok) in [("1/2/3/4", true), ("1/-/-/-", true), ("1/2/-/-", false), ("-/1/1/1", false), ("12345678901/1/1/1", false), ("", false), ("1/2/3/4/5", false)] {
            assert_eq!(rtt(s.as_bytes()), ok, "{s}");
        }
        for (s, ok) in [
            ("mstnw/64240/1460/8/52/d", true), ("-/1/-/-/1/-", true), ("mx254w/1/1/1/1/de", true), ("x/1/1/1/1/d", false), ("m/1/1/1/1/x", false),
            ("m/123456/1/1/1/d", false), ("/1/1/1/1/d", false), ("m/1/1-/1/1/d", false), ("m/1/1/1/1", false),
        ] {
            assert_eq!(syn(s.as_bytes()), ok, "{s}");
        }
    }

    #[test]
    fn keys() {
        let k = |q: Question| q.key();
        // a `?` that is the path's own is not the query's
        assert_ne!(k(Question { path: b"/x?y", args: b"", ..Q }), k(Question { path: b"/x", args: b"y", ..Q }));
        let css = Question { path: b"/a.css", args: b"", ..Q };
        assert_eq!(k(css), k(Question { path: b"/b/c.WOFF2", method: b"HEAD", ..css }));
        for other in [
            Question { method: b"POST", ..css }, Question { args: b"v=1", ..css }, Question { path: b"/a.php/b.css", ..css }, Question { path: b"/a.PHP5.css", ..css },
            Question { path: b"/css", ..css }, Question { host: b"b.gr", ..css }, Question { ip: b"203.0.113.8", ..css }, Question { proxied: true, ..css },
            Question { scope: b"cpanel", ..css },
        ] {
            assert_ne!(k(css), k(other), "{other:?}");
        }
        assert_ne!(k(Question { plain: true, ..Q }), k(Q));
        assert_ne!(k(Question { method: b"POST", ..Q }), k(Q));
        assert_ne!(k(Question { scheme: b"http", ..Q }), k(Q));
        // the country and the like come with the address
        assert_eq!(k(Question { ua: b"other", country: b"", asn: Asn::Unknown, ..Q }), k(Q));
    }

    #[test]
    fn differences() {
        let d = |a: &str, b: &str| differ(a.as_bytes(), b.as_bytes());
        assert!(d("/d?a=1&b=2", "/d?a=1&b=2").is_empty());
        assert_eq!(d("/d?a=1&b=2&c", "/d?a=1&b=3"), ["b", "c"]);
        assert!(d("/d?asn=1&asnb=0", "/d?asn=1&asnb=17").is_empty());
        assert_eq!(d("/d?asnb=0", "/d?asn=1&asnb=17"), ["asn"]);
        assert_eq!(d("/d?asnb=1", "/d?asnb=17"), ["asnb"]);
    }
}
