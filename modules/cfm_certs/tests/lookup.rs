use cfm_certs::{index::Pair, Dump, Entry, Index};

fn unescape(s: &str) -> Vec<u8> {
    if s == "%00" {
        return Vec::new();
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn pem(tag: &str) -> (String, String) {
    (
        format!("-----BEGIN CERTIFICATE-----\n{tag}\n-----END CERTIFICATE-----\n"),
        format!("-----BEGIN PRIVATE KEY-----\n{tag}\n-----END PRIVATE KEY-----\n"),
    )
}

#[test]
fn fixture() {
    let text = include_str!("fixtures/lookup.txt");
    let mut d = Dump {
        complete: true,
        ..Dump::default()
    };
    let mut queries = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() || f[0].starts_with('#') {
            continue;
        }
        assert_eq!(f.len(), 3, "bad line {line:?}");
        let name = unescape(f[1]);
        let (c, k) = pem(f[2]);
        let e = Entry {
            name: Some(String::from_utf8(name.clone()).unwrap()),
            cert_pem: Some(c),
            key_pem: Some(k),
        };
        match f[0] {
            "exact" => d.exact.push(e),
            "wild" => d.wild.push(e),
            "q" => queries.push((name, f[2].to_string(), line.to_string())),
            o => panic!("bad kind {o}"),
        }
    }
    let (ix, st) = Index::build(&d);
    assert_eq!(st.fail, 1, "the \".\" entry normalises to no name");
    let blob = cfm_certs::encode(&ix).unwrap();
    let v = cfm_certs::BlobView::open(&blob).unwrap();
    assert_eq!(cfm_certs::self_check(&ix, &blob).unwrap(), 0);
    for (sni, want, line) in &queries {
        let got = ix
            .lookup(sni)
            .map(|p: &Pair| p.cert_pem.lines().nth(1).unwrap().to_string());
        let want = if want == "-" {
            None
        } else {
            Some(want.clone())
        };
        assert_eq!(got, want, "index: {line}");
        let got_b = v.lookup(sni).map(|(c, _)| {
            std::str::from_utf8(c)
                .unwrap()
                .lines()
                .nth(1)
                .unwrap()
                .to_string()
        });
        assert_eq!(got_b, want, "blob: {line}");
    }
    assert!(queries.len() >= 20);
}
