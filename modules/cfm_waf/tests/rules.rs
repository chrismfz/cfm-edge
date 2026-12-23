use cfm_waf::{Body, BodyStatus, Needs, Part, Request, RuleSet};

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
        raw: head,
        body_len: head.len() as u64,
        body: Body::Other,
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
    let (h, nr) = set.eval(&req(b"POST", oct, b"<?php system($_GET[1]);"));
    assert!(nr.is_empty());
    assert_eq!(h.len(), 1);
    assert_eq!(
        (h[0].id, h[0].tag.as_str(), h[0].target),
        (416, "PHP_FILE", "raw_head")
    );
    // an absent Content-Type is "", which the negated pm passes (the Lua's _NONE)
    assert_eq!(set.eval(&req(b"PUT", none, b"GIF89a<?=1")).0.len(), 1);
    assert!(set.eval(&req(b"POST", mp, b"<?php")).0.is_empty());
    assert!(set.eval(&req(b"GET", oct, b"<?php")).0.is_empty());
    assert!(set.eval(&req(b"POST", oct, b"hello")).0.is_empty());
    // an empty first Content-Type line: the first non-empty one counts
    let two: &[(&[u8], &[u8])] = &[(b"Content-Type", b""), (b"Content-Type", b"multipart/x")];
    assert!(set.eval(&req(b"POST", two, b"<?php")).0.is_empty());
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
        // a later engine's rule says so, whatever else is new to this one
        (
            r#"{"id": 9, "engine_min": 9, "zzz": 1, "where": [{"t": "nope"}]}"#,
            "engine_min 9",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw"}], "head": 9, "scope": "whole", "match": [{"op": "pm", "v": "a"}]}"#,
            "scope: not in this engine",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "raw needs a head",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw"}], "head": 32769, "match": [{"op": "pm", "v": "a"}]}"#,
            "past the window",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "file"}], "raw_max": 32769, "match": [{"op": "pm", "v": "a"}]}"#,
            "past the window",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "raw_max": 9, "match": [{"op": "pm", "v": "a"}]}"#,
            "raw_max: only",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "file", "class": ["zipp"]}], "match": [{"op": "pm", "v": "a"}]}"#,
            "where.class: unknown zipp",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "field", "class_not": ["zip"]}], "match": [{"op": "pm", "v": "a"}]}"#,
            "where.class: not for field",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "file", "part": "name"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "where.part name: not for file",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "field", "key": "a"}], "match": [{"op": "pm", "v": "a"}]}"#,
            "takes no key",
        ),
        (
            r#"{"id": 9, "tag": "X", "legs": [{"tag": "Y", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "the rule itself has no tag",
        ),
        (
            r#"{"id": 9, "head": 9, "legs": [{"tag": "Y", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "the rule itself has no head",
        ),
        (r#"{"id": 9, "legs": []}"#, "legs: 1 to"),
        (
            r#"{"id": 9, "legs": [{"where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "no tag",
        ),
        (
            r#"{"id": 9, "legs": [{"tag": "Y", "id": 1, "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "legs: unknown field id",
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
            raw: b"",
            body_len: 0,
            body: Body::Other,
            body_status: st,
        })
        .0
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

/// Rule 402's shape (its two checks come with the engine that has them; `pm`
/// stands in for the second).
const R402: &str = r#"{"id": 402, "name": "rule_upload_content", "rev": 1,
 "when": {"method": ["POST"], "ct": ["multipart/form-data"]},
 "legs": [
  {"tag": "PHP_TAG", "where": [{"t": "raw"}], "head": 2048, "tf": ["lowercase"],
   "match": [{"op": "pm", "v": ["<?php"]}]},
  {"tag": "SUPERGLOBAL", "where": [{"t": "file"}], "raw_max": 2048, "tf": ["lowercase"],
   "match": [{"op": "pm", "v": ["$_get", "$_post"]}, {"op": "pm", "v": ["<?"]}]},
  {"tag": "MVG", "where": [{"t": "raw"}], "head": 2048, "tf": ["lowercase"],
   "match": [{"op": "pm", "v": ["push graphic-context"]}]}]}"#;

const CT_MP: &[(&[u8], &[u8])] = &[(b"Content-Type", b"multipart/form-data; boundary=b")];
const CT_UE: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];

fn part<'a>(file: bool, name: &'a str, body: &[u8], content: &[u8]) -> Part<'a> {
    let start = body
        .windows(content.len())
        .position(|w| w == content)
        .unwrap();
    Part {
        file,
        name: name.as_bytes(),
        filename: if file { b"Photo.JPG" } else { b"" },
        ct: if file { b"image/jpeg" } else { b"" },
        class: "jpeg",
        start,
        end: start + content.len(),
    }
}

fn mp<'a>(raw: &'a [u8], body: Body<'a>) -> Request<'a> {
    Request {
        body,
        ..req(b"POST", CT_MP, raw)
    }
}

fn hits(set: &RuleSet, r: &Request) -> String {
    let l = set.line(r);
    let i = l.find("done=1").unwrap();
    l[i + 6..].trim_start().to_string()
}

#[test]
fn legs_the_first_that_matches_wins() {
    let set = RuleSet::load(file(&[R402, R416]).as_bytes());
    assert!(set.not_loaded.is_empty(), "{:?}", set.not_loaded);
    assert_eq!(
        set.needs(b"POST", CT_MP),
        Needs {
            capture: 2048,
            parts: true
        }
    );
    // 402's `when` says no: 416's 256 bytes only
    assert_eq!(
        set.needs(b"POST", CT_UE),
        Needs {
            capture: 256,
            parts: false
        }
    );
    assert_eq!(set.needs(b"GET", CT_MP), Needs::default());

    let b = b"--b\r\n..\r\n\r\nxx $_GET[1] <? yy PUSH graphic-context";
    let p = [part(true, "up[0]", b, b"xx $_GET[1] <? yy")];
    assert_eq!(
        hits(&set, &mp(b, Body::Parts(&p))),
        "402:SUPERGLOBAL;t=file;k=up%5B0%5D;o=14;past=0"
    );
    let b2 = [&b[..], b" <?PHP"].concat();
    let p = [part(true, "up", &b2, b"xx $_GET[1] <? yy")];
    assert_eq!(
        hits(&set, &mp(&b2, Body::Parts(&p))),
        format!("402:PHP_TAG;t=raw;o={};past=0", b.len() + 1)
    );
    // the two needles in two files, or in fields, are not one file's
    let b = b"--b\r\n\r\nxx $_GET[1]\r\n--b\r\n\r\n<? yy";
    let p = [
        part(true, "a", b, b"xx $_GET[1]"),
        part(true, "b", b, b"<? yy"),
    ];
    assert_eq!(hits(&set, &mp(b, Body::Parts(&p))), "");
    let b = b"--b\r\n\r\nxx $_GET[1] <?";
    let p = [part(false, "a", b, b"xx $_GET[1] <?")];
    assert_eq!(hits(&set, &mp(b, Body::Parts(&p))), "");
}

#[test]
fn not_reported_keeps_the_legs_order() {
    let set = RuleSet::load(file(&[R402, R416]).as_bytes());
    // no parser (cfm_body off): a hit before the leg it needs stands ...
    let r = |b: &'static [u8]| hits(&set, &mp(b, Body::Unread));
    assert_eq!(r(b"--b <?php"), "402:PHP_TAG;t=raw;o=4;past=0");
    // ... and one after it does not: the Lua decides 402, 416 is answered
    assert_eq!(r(b"--b push graphic-context"), "nr=402");
    assert_eq!(r(b"--b"), "nr=402");
    assert_eq!(
        set.line(&mp(b"--b", Body::Unread)),
        format!("v=1 set={} done=1 nr=402", set.set_id())
    );
    // fewer bytes kept than the rule reads (another method or type when the
    // body came): not read, unless they are the whole body
    let mut q = mp(b"--b <?php", Body::Parts(&[]));
    q.body_len = 5000;
    assert_eq!(hits(&set, &q), "nr=402");
    q.raw = b"";
    assert_eq!(hits(&set, &q), "nr=402");
    let mut q = req(b"POST", CT_UE, b"");
    q.body_len = 1;
    assert_eq!(hits(&set, &q), "nr=416");
}

#[test]
fn all_of_and_unread() {
    let r = |all: &str| {
        let s = RuleSet::load(
            file(&[&format!(
                r#"{{"id": 7, "tag": "T", "where": [{{"t": "field"}}], "match": [{{"op": "pm", "v": "x"}}],
                "all_of": [{{"where": [{{"t": "body_status"}}], "match": [{{"op": "eq", "v": "{all}"}}]}}]}}"#
            )])
            .as_bytes(),
        );
        assert!(s.not_loaded.is_empty(), "{:?}", s.not_loaded);
        hits(&s, &mp(b"--b x", Body::Unread))
    };
    assert_eq!(r("ok"), "nr=7");
    // whatever the unread part holds, the rule cannot match
    assert_eq!(r("malformed"), "");
}

fn one(rule: &str) -> RuleSet {
    let s = RuleSet::load(file(&[rule]).as_bytes());
    assert!(s.not_loaded.is_empty(), "{:?}", s.not_loaded);
    s
}

#[test]
fn part_targets() {
    let t = |wh: &str, op: &str| {
        one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{wh}], "tf": ["lowercase"], "match": [{op}]}}"#
        ))
    };
    let b = b"--b\r\n\r\nHELLO\r\n--b\r\n\r\nWorld Hello";
    let ps = [
        part(false, "Note[X]", b, b"HELLO"),
        part(true, "up", b, b"World Hello"),
    ];
    let q = mp(b, Body::Parts(&ps));
    let pm = |v: &str| format!(r#"{{"op": "pm", "v": "{v}"}}"#);
    let r = |wh: &str, v: &str| hits(&t(wh, &pm(v)), &q);
    assert_eq!(
        r(r#"{"t": "file"}"#, "hello"),
        "7:T;t=file;k=up;o=27;past=0"
    );
    assert_eq!(
        r(r#"{"t": "field"}"#, "hello"),
        "7:T;t=field;k=Note%5BX%5D;o=7;past=0"
    );
    assert_eq!(r(r#"{"t": "field"}"#, "world"), "");
    assert_eq!(
        r(r#"{"t": "field", "part": "name"}"#, "note["),
        "7:T;t=field_name;k=Note%5BX%5D;o=7;past=0"
    );
    assert_eq!(r(r#"{"t": "field", "part": "name"}"#, "up"), "");
    assert_eq!(
        r(r#"{"t": "file_name"}"#, "photo.jpg"),
        "7:T;t=file_name;k=up;o=21;past=0"
    );
    assert_eq!(
        r(r#"{"t": "file_ct"}"#, "image/"),
        "7:T;t=file_ct;k=up;o=21;past=0"
    );
    assert_eq!(
        r(r#"{"t": "file", "class": ["jpeg", "png"]}"#, "hello"),
        r(r#"{"t": "file"}"#, "hello")
    );
    assert_eq!(r(r#"{"t": "file", "class": "png"}"#, "hello"), "");
    assert_eq!(r(r#"{"t": "file", "class_not": ["jpeg"]}"#, "hello"), "");
    // no part: nothing to match, a negated operator neither
    let neg = t(
        r#"{"t": "file"}"#,
        r#"{"op": "pm", "v": "zz", "negate": true}"#,
    );
    assert_eq!(hits(&neg, &q), "7:T;t=file;k=up;o=21;past=0");
    assert_eq!(hits(&neg, &mp(b"", Body::Parts(&[]))), "");
    assert_eq!(hits(&neg, &mp(b"", Body::Other)), "");
}

#[test]
fn raw_max_and_head() {
    let b = b"--b\r\n\r\nabcdef";
    let ps = [part(true, "up", b, b"abcdef")];
    let q = mp(b, Body::Parts(&ps));
    let r = |f: &str, v: &str| {
        hits(
            &one(&format!(
                r#"{{"id": 7, "tag": "T", "where": [{{"t": "file"}}], {f}, "match": [{{"op": "pm", "v": "{v}"}}]}}"#
            )),
            &q,
        )
    };
    // the content starts at 7: 10 raw bytes hold "abc"
    assert_eq!(r(r#""raw_max": 10"#, "abc"), "7:T;t=file;k=up;o=7;past=0");
    assert_eq!(r(r#""raw_max": 10"#, "abcd"), "");
    assert_eq!(r(r#""raw_max": 7"#, "a"), "");
    assert_eq!(r(r#""head": 4"#, "abcd"), "7:T;t=file;k=up;o=7;past=0");
    assert_eq!(r(r#""head": 4"#, "de"), "");
    assert_eq!(r(r#""head": 4, "raw_max": 9"#, "abc"), "");
}

#[test]
fn urlencoded_fields_are_decoded() {
    let s = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "field"}], "tf": ["lowercase"], "match": [{"op": "pm", "v": "<?php"}]}"#,
    );
    let q = |b: &'static [u8]| {
        hits(
            &s,
            &Request {
                body: Body::Form,
                ..req(b"POST", CT_UE, b)
            },
        )
    };
    assert_eq!(
        q(b"a=1&b%5B%5D=x+%3c%3FPHP+1"),
        "7:T;t=field;k=b%5B%5D;o=14;past=0"
    );
    assert_eq!(q(b"a=1&b=<?php"), "7:T;t=field;k=b;o=6;past=0");
    assert_eq!(q(b"<?php=1&a=<?+php"), "");
    // PHP registers nothing under an empty name
    assert_eq!(q(b"=<?php&[a]=<?php&+=<?php"), "");
    let n = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "field", "part": "name"}], "match": [{"op": "pm", "v": "<?php"}]}"#,
    );
    let r = Request {
        body: Body::Form,
        ..req(b"POST", CT_UE, b"a=<?php&x%3c?php")
    };
    assert_eq!(hits(&n, &r), "7:T;t=field_name;k=x%3C%3Fphp;o=9;past=0");
    // the key on the line is bounded
    let long = [&[b'k'; 9000][..], b"=<?php"].concat();
    let r = Request {
        body: Body::Form,
        ..req(b"POST", CT_UE, &long)
    };
    assert_eq!(
        hits(&s, &r),
        format!("7:T;t=field;k={};o=9001;past=0", "k".repeat(64))
    );
}

#[test]
fn past_the_budget_the_rules_left_are_named() {
    let set = RuleSet::load(file(&[R402, R416]).as_bytes());
    let b = b"--b <?php";
    let q = mp(b, Body::Parts(&[]));
    let (h, nr) = set.eval_within(&q, 1000);
    assert_eq!((h.len(), nr.len()), (1, 0));
    // the first rule spends it: the others are not tried
    let (h, nr) = set.eval_within(&q, 10);
    assert!(h.is_empty());
    assert_eq!(nr, [402, 416]);
    // each budget gives a prefix of the whole answer, then nr
    let whole = set.eval(&q).0;
    for n in 0..1000 {
        let (h, nr) = set.eval_within(&q, n);
        assert_eq!(h[..], whole[..h.len()]);
        assert!(h.len() == whole.len() || !nr.is_empty(), "{n}: silent");
    }
}
