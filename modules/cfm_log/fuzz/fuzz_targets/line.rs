//! Any bytes as what a client and a site send: a line of its columns, and nothing of theirs that ends one early.
#![no_main]
use cfm_log::{differences, line, Request};
use libfuzzer_sys::fuzz_target;

struct Req<'a> {
    parts: Vec<&'a [u8]>,
}

const FIXED: [(&str, &[u8]); 6] = [
    ("connection_requests", b"1"), ("https", b"on"), ("cfm_ja4", b"x"), ("cfm_upstream", b"cfm_apache_micro"), ("host", b"a.test"),
    ("scheme", b"http"),
];

impl Req<'_> {
    fn part(&self, i: usize) -> Option<&[u8]> {
        self.parts.get(i).copied().filter(|p| *p != b"\0")
    }
}

impl Request for Req<'_> {
    fn var(&self, name: &str) -> Option<&[u8]> {
        let names = [
            "request_method", "request_uri", "http_cookie", "upstream_http_location", "http_user_agent", "cfm_h2fp", "cfm_syn", "cfm_tls_rtt",
            "cfm_ja4n", "cfm_qtp", "cfm_hdr_names", "http_accept_language", "http_accept", "http_sec_ch_ua_platform", "cfm_micro_why",
            "upstream_cache_status", "upstream_http_vary", "tcpinfo_rtt", "http_cf_visitor", "realip_remote_addr", "remote_addr",
        ];
        match FIXED.iter().find(|f| f.0 == name) {
            Some(f) => Some(f.1),
            None => names.iter().position(|n| *n == name).and_then(|i| self.part(i)),
        }
    }
    fn headers(&self) -> Vec<(&[u8], &[u8])> {
        vec![(b"content-type", self.part(21).unwrap_or(b"")), (b"sec-fetch-mode", self.part(22).unwrap_or(b""))]
    }
    fn set_cookies(&self) -> Vec<&[u8]> {
        self.parts.iter().skip(26).copied().collect()
    }
    fn location(&self) -> Option<&[u8]> {
        self.part(23)
    }
    fn args(&self) -> &[u8] {
        self.part(1).unwrap_or(b"")
    }
    fn body(&self, most: usize) -> Option<Vec<u8>> {
        self.part(24).filter(|b| b.len() <= most).map(<[u8]>::to_vec)
    }
    fn unstorable(&self) -> Option<&[u8]> {
        self.part(25)
    }
}

fuzz_target!(|d: &[u8]| {
    let r = Req { parts: d.split(|&c| c == b'\xff').collect() };
    let mut l = Vec::new();
    line(&r, &mut l);
    // (what nginx says itself holds none: here it may)
    let own = [19, 20].iter().all(|&i| r.part(i).is_none_or(|p| !p.iter().any(|c| b"\t\r\n".contains(c))));
    let own = own && r.part(0).is_none_or(|p| !p.iter().any(|c| b"\t\r\n".contains(c)));
    if own {
        let n = l.iter().filter(|&&c| c == b'\t').count();
        assert!((13..=16).contains(&n) && l.iter().filter(|&&c| c == b'\n').count() == 1 && l.ends_with(b"\n"));
        if n == 16 {
            let ext = &l[l.iter().rposition(|&c| c == b'\t').unwrap() + 1..l.len() - 1];
            let ok = |c: &u8| c.is_ascii_alphanumeric() || b"{}\":,_.-/".contains(c);
            assert!(ext.starts_with(b"{\"") && ext.ends_with(b"}") && ext.iter().all(ok));
        }
    }
    assert!(differences(&l, &l).is_empty());
    differences(&l, d);
});
