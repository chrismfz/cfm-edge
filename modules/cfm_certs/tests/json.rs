use cfm_certs::{parse_dump, Error, Limits};

fn p(s: &str) -> Result<cfm_certs::Dump, Error> {
    parse_dump(s.as_bytes(), Limits::default())
}

#[test]
fn reads_the_daemon_shape() {
    let d = p(r#"{"version":"v9","complete":true,"generated_at":"2026-12-16T00:00:00Z",
        "count":2,"exact":[{"host":"a.gr","cert_pem":"C","key_pem":"K","fp":"x","n":[1,{"y":null}]}],
        "wild":[{"suffix":"b.gr","cert":"C2","key":"K2"}]}"#)
    .unwrap();
    assert_eq!(d.version, "v9");
    assert!(d.complete);
    assert_eq!(d.generated_at.as_deref(), Some("2026-12-16T00:00:00Z"));
    assert_eq!(d.exact[0].name.as_deref(), Some("a.gr"));
    assert_eq!(d.exact[0].cert_pem.as_deref(), Some("C"));
    assert_eq!(d.wild[0].name.as_deref(), Some("b.gr"));
    assert_eq!(d.wild[0].key_pem.as_deref(), Some("K2"));
}

#[test]
fn lua_or_chains() {
    // lower case first, then the Go field names
    let d = p(r#"{"Version":"V","version":"v","Exact":[{"Host":"X"}],"exact":[
        {"Host":"H","host":"h","CertPEM":"c3","cert":"c2","cert_pem":"c1","KeyPEM":"k3","key":"k2"}]}"#)
    .unwrap();
    assert_eq!(d.version, "v");
    assert_eq!(d.exact.len(), 1);
    let e = &d.exact[0];
    assert_eq!(
        (
            e.name.as_deref(),
            e.cert_pem.as_deref(),
            e.key_pem.as_deref()
        ),
        (Some("h"), Some("c1"), Some("k2"))
    );
    let d = p(r#"{"Version":"V","Exact":[{"Host":"X","CertPEM":"c","KeyPEM":"k"}]}"#).unwrap();
    assert_eq!(d.version, "V");
    assert_eq!(d.exact[0].name.as_deref(), Some("X"));
    // a wild entry has no host, an exact one no suffix
    let d = p(r#"{"wild":[{"host":"h"}],"exact":[{"suffix":"s"}]}"#).unwrap();
    assert_eq!(d.wild[0].name, None);
    assert_eq!(d.exact[0].name, None);
}

#[test]
fn complete_only_when_true() {
    for (v, want) in [
        ("true", true),
        ("false", false),
        ("1", false),
        ("\"true\"", false),
        ("null", false),
    ] {
        assert_eq!(
            p(&format!(r#"{{"complete":{v}}}"#)).unwrap().complete,
            want,
            "{v}"
        );
    }
    assert!(!p("{}").unwrap().complete);
}

#[test]
fn non_string_is_absent_and_last_key_wins() {
    let d = p(r#"{"version":5,"exact":[{"host":"a","host":null,"cert_pem":"c","cert_pem":"d"}]}"#)
        .unwrap();
    assert_eq!(d.version, "");
    assert_eq!(d.exact[0].name, None);
    assert_eq!(d.exact[0].cert_pem.as_deref(), Some("d"));
    // not an array: no entries
    assert!(p(r#"{"exact":{"a":1}}"#).unwrap().exact.is_empty());
}

#[test]
fn escapes() {
    let d = p(r#"{"version":"a\n\"\\\/\u00e9\ud83d\ude00\t"}"#).unwrap();
    assert_eq!(d.version, "a\n\"\\/é😀\t");
}

#[test]
fn rejects() {
    for bad in [
        "",
        "{",
        "[]",
        r#"{"exact":[1]}"#,
        r#"{"exact":["x"]}"#,
        r#"{"a":1,}"#,
        r#"{"a":01}"#,
        r#"{"a":1.}"#,
        r#"{"a":tru}"#,
        "{\"a\":\"\x01\"}",
        r#"{"a":"\ud800"}"#,
        r#"{"a":"\udc00"}"#,
        r#"{"a":"\ud800\u0041"}"#,
        r#"{"a":"\x"}"#,
        r#"{} {}"#,
        r#"{"a" 1}"#,
        r#"{"a":"\u12"}"#,
    ] {
        assert!(p(bad).is_err(), "{bad:?}");
    }
    assert!(parse_dump(b"{\"a\":\"\xff\"}", Limits::default()).is_err());
}

#[test]
fn limits() {
    let lim = Limits {
        max_input: 100,
        max_entries: 2,
        max_string: 8,
        max_depth: 3,
    };
    assert_eq!(parse_dump(&[b' '; 101], lim), Err(Error::TooLarge));
    assert_eq!(
        parse_dump(br#"{"exact":[{},{},{}]}"#, lim),
        Err(Error::TooManyEntries)
    );
    assert_eq!(
        parse_dump(br#"{"exact":[{}],"wild":[{},{}]}"#, lim),
        Err(Error::TooManyEntries)
    );
    assert_eq!(
        parse_dump(br#"{"version":"123456789"}"#, lim),
        Err(Error::StringTooLong)
    );
    assert_eq!(parse_dump(br#"{"x":[[[[1]]]]}"#, lim), Err(Error::TooDeep));
    assert!(parse_dump(br#"{"x":[[1]]}"#, lim).is_ok());
    // deep nesting at default limits: an error, never a stack overflow
    let deep = "[".repeat(100_000);
    assert_eq!(p(&format!(r#"{{"x":{deep}}}"#)), Err(Error::TooDeep));
}
