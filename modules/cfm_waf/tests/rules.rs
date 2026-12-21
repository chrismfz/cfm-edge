use cfm_waf::{BodyStatus, Request, RuleSet};

const R416: &str = r#"{"id": 416, "name": "rule_php_file_body",
 "description": "A POST / PUT / PATCH body that IS a PHP file (or a GIF polyglot)",
 "rev": 1, "tag": "BODY_IS_",
 "tags": ["WAF_PHP_WEBSHELL_BODY"], "engine_min": 1, "phase": "body",
 "where": [{"t": "raw_head"}],
 "match": [{"op": "check", "v": "php_file_start"}],
 "all_of": [{"where": [{"t": "header", "key": "content-type"}], "tf": ["lowercase"],
             "match": [{"op": "pm", "v": ["multipart/"], "negate": true}]}],
 "when": {"method": ["POST", "PUT", "PATCH"]}}"#;

fn file(rules: &[&str]) -> String {
    format!(
        r#"{{"version": 1, "engine_min": 1, "window": 32768, "rules": [{}]}}"#,
        rules.join(",")
    )
}

fn req<'a>(method: &'a [u8], headers: &'a [(&'a [u8], &'a [u8])], head: &'a [u8]) -> Request<'a> {
    Request {
        method,
        headers,
        raw_head: head,
        body_status: BodyStatus::Ok,
    }
}

#[test]
fn rule_416() {
    let set = RuleSet::load(file(&[R416]).as_bytes());
    assert!(set.error.is_none(), "{:?}", set.error);
    assert!(set.not_loaded.is_empty(), "{:?}", set.not_loaded);
    assert!(set.is_loaded(416) && !set.is_loaded(402));
    let oct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/octet-stream")];
    let mp: &[(&[u8], &[u8])] = &[(b"content-TYPE", b"Multipart/Form-Data; boundary=x")];
    let none: &[(&[u8], &[u8])] = &[];
    let h = set.eval(&req(b"POST", oct, b"<?php system($_GET[1]);"));
    assert_eq!(h.len(), 1);
    assert_eq!(
        (h[0].id, h[0].tag.as_str(), h[0].target),
        (416, "PHP_FILE", "raw_head")
    );
    // an absent Content-Type is "", which the negated pm passes (the Lua's _NONE)
    assert_eq!(set.eval(&req(b"PUT", none, b"GIF89a<?=1")).len(), 1);
    assert!(set.eval(&req(b"POST", mp, b"<?php")).is_empty());
    assert!(set.eval(&req(b"GET", oct, b"<?php")).is_empty());
    assert!(set.eval(&req(b"POST", oct, b"hello")).is_empty());
    // an empty first Content-Type line: the first non-empty one counts
    let two: &[(&[u8], &[u8])] = &[(b"Content-Type", b""), (b"Content-Type", b"multipart/x")];
    assert!(set.eval(&req(b"POST", two, b"<?php")).is_empty());
    assert_eq!(
        set.line(&req(b"POST", oct, b"<?php")),
        format!(
            "v=1 set={} done=1 416:PHP_FILE;t=raw_head;o=0;past=0",
            set.set_id()
        )
    );
    assert_eq!(
        set.line(&req(b"POST", oct, b"x")),
        format!("v=1 set={} done=1", set.set_id())
    );
}

#[test]
fn not_loaded_per_rule() {
    let cases: &[(&str, &str)] = &[
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "args"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "not in this engine",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "nope"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "unknown",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "rx", "v": "a"}]}"#,
            "not in this engine",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "check", "v": "nope"}]}"#,
            "unknown",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "tf": ["html_entity"], "match": [{"op": "pm", "v": "a"}]}"#,
            "not in this engine",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "zzz": 1}"#,
            "unknown field",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "engine_min": 2}"#,
            "engine_min",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "weight": 5}"#,
            "weight",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "multi": true}"#,
            "multi",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "when": {"class": ["zip"]}}"#,
            "class",
        ),
        (
            r#"{"id": 9, "tag": "x", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "tag",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": []}"#,
            "match",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head", "not": ["a"]}], "match": [{"op": "pm", "v": "a"}]}"#,
            "not",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "header"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "key",
        ),
        (
            r#"{"id": 9, "tag": "X", "tag": "Y", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "repeated",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": ""}]}"#,
            "pm",
        ),
    ];
    for (r, why) in cases {
        let set = RuleSet::load(file(&[R416, r]).as_bytes());
        assert!(set.error.is_none());
        assert!(set.is_loaded(416), "{r}: 416 lost");
        assert!(!set.is_loaded(9), "{r}: loaded");
        assert_eq!(set.not_loaded.len(), 1, "{r}");
        assert_eq!(set.not_loaded[0].0, "9");
        assert!(
            set.not_loaded[0].1.contains(why),
            "{r}: {:?}",
            set.not_loaded[0].1
        );
    }
    // no id: named by its index
    let set = RuleSet::load(file(&[R416, r#"{"tag": "X"}"#]).as_bytes());
    assert_eq!(set.not_loaded[0].0, "#1");
    // a repeated id: neither copy decides
    let set = RuleSet::load(file(&[R416, R416]).as_bytes());
    assert!(set.is_loaded(416));
    assert_eq!(
        set.not_loaded,
        vec![("416".to_string(), "repeated id".to_string())]
    );
    let bad416 = R416.replace("php_file_start", "nope");
    let set = RuleSet::load(file(&[R416, &bad416]).as_bytes());
    assert!(!set.is_loaded(416), "a refused twin must unload the id");
    let set = RuleSet::load(file(&[&bad416, R416]).as_bytes());
    assert!(!set.is_loaded(416));
    assert!(
        set.summary()
            .contains("not_loaded=416:check%3A%20unknown%20nope,416:repeated%20id"),
        "{}",
        set.summary()
    );
}

#[test]
fn file_level() {
    for (f, why) in [
        ("not json", "not JSON"),
        ("[]", "expected an object"),
        (r#"{"version": 2, "rules": []}"#, "version 2"),
        (r#"{"rules": []}"#, "no version"),
        (
            r#"{"version": 1, "engine_min": 3, "rules": []}"#,
            "engine_min 3",
        ),
        (
            r#"{"version": 1, "rules": [], "other": 1}"#,
            "unknown field",
        ),
        (r#"{"version": 1, "window": 0, "rules": []}"#, "window"),
        (r#"{"version": 1}"#, "no rules"),
    ] {
        let set = RuleSet::load(f.as_bytes());
        assert!(set.rules.is_empty());
        let e = set.error.as_deref().unwrap_or("");
        assert!(e.contains(why), "{f}: {e}");
        assert!(
            set.summary().contains("loaded=0 error="),
            "{}",
            set.summary()
        );
    }
    let set = RuleSet::load(br#"{"version": 1, "rules": []}"#);
    assert!(set.error.is_none());
    assert_eq!(set.window, 32768);
    assert!(set.summary().starts_with("engine=1 sha256="));
}

#[test]
fn operators() {
    let r = |m: &str| {
        RuleSet::load(
            file(&[&format!(r#"{{"id": 5, "tag": "T", "where": [{{"t": "header", "key": "x-a"}}, {{"t": "body_status"}}], "tf": ["lowercase"], "match": {m}}}"#)])
                .as_bytes(),
        )
    };
    let hs: &[(&[u8], &[u8])] = &[(b"X-A", b"Foo BAR baz")];
    let q = |set: &RuleSet, st| {
        set.eval(&Request {
            method: b"GET",
            headers: hs,
            raw_head: b"",
            body_status: st,
        })
    };
    let s = r(r#"[{"op": "pm_all", "v": ["bar", "foo"]}]"#);
    let h = q(&s, BodyStatus::Ok);
    assert_eq!(
        (h.len(), h[0].target, h[0].key.as_deref(), h[0].offset),
        (1, "header", Some(&b"x-a"[..]), 0)
    );
    assert!(q(
        &r(r#"[{"op": "pm_all", "v": ["bar", "qux"]}]"#),
        BodyStatus::Ok
    )
    .is_empty());
    let h = q(&r(r#"[{"op": "pm", "v": ["baz"]}]"#), BodyStatus::Ok);
    assert_eq!(h[0].offset, 8);
    // the second target: body_status
    let h = q(
        &r(r#"[{"op": "eq", "v": ["malformed"]}]"#),
        BodyStatus::Malformed,
    );
    assert_eq!((h.len(), h[0].target), (1, "body_status"));
    assert!(q(&r(r#"[{"op": "eq", "v": ["malformed"]}]"#), BodyStatus::Ok).is_empty());
    // AND of operators on the same value
    assert_eq!(
        q(
            &r(r#"[{"op": "pm", "v": "foo"}, {"op": "pm", "v": "zzz", "negate": true}]"#),
            BodyStatus::Ok
        )
        .len(),
        1
    );
    assert!(q(
        &r(r#"[{"op": "pm", "v": "foo"}, {"op": "pm", "v": "baz", "negate": true}]"#),
        BodyStatus::Ok
    )
    .is_empty());
}

#[test]
fn escape_keys() {
    assert_eq!(cfm_waf::escape(b"a b;c,d%_.-"), "a%20b%3Bc%2Cd%25_.-");
}

#[test]
fn name_and_description() {
    let set = RuleSet::load(file(&[R416]).as_bytes());
    let r = &set.rules[0];
    assert_eq!(r.name.as_deref(), Some("rule_php_file_body"));
    assert!(r.description.as_deref().unwrap_or("").starts_with("A POST"));
    // both are optional: a rule without them loads
    let bare =
        r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}"#;
    let set = RuleSet::load(file(&[R416, bare]).as_bytes());
    assert!(set.is_loaded(9) && set.rules[1].name.is_none());
    for (extra, why) in [
        (r#""name": "Rule-9""#, "name"),
        (r#""name": """#, "name"),
        (r#""name": "9rule""#, "name"),
        (r#""name": "rule_php_file_body""#, "repeated name"),
        (r#""description": "two\nlines""#, "description"),
        (r#""description": """#, "description"),
        (r#""name": 5"#, "name"),
    ] {
        let r = format!(
            r#"{{"id": 9, {extra}, "tag": "X", "where": [{{"t": "raw_head"}}], "match": [{{"op": "pm", "v": "a"}}]}}"#
        );
        let set = RuleSet::load(file(&[R416, &r]).as_bytes());
        assert!(set.is_loaded(416) && !set.is_loaded(9), "{r}");
        assert!(
            set.not_loaded[0].1.contains(why),
            "{r}: {:?}",
            set.not_loaded
        );
    }
}
