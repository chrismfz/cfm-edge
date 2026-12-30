use cfm_waf::rx::{Found, Rx};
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
        whole: None,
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
            r#"{"id": 9, "engine_min": 99, "zzz": 1, "where": [{"t": "nope"}]}"#,
            "engine_min 99",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw"}], "rate": {}, "match": [{"op": "pm", "v": "a"}]}"#,
            "rate: not in this engine",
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
            "each has a tag, so the rule itself has none",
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
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "sqli", "v": "a"}]}"#,
            "not in this engine",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "check", "v": "nope"}]}"#,
            "unknown",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "tf": ["base64"], "match": [{"op": "pm", "v": "a"}]}"#,
            "tf base64: only with scope whole",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "zzz": 1}"#,
            "unknown field",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "engine_min": 99}"#,
            "engine_min",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "weight": 5}"#,
            "weight",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a", "negate": true}], "multi": true}"#,
            "multi: not with a negated operator",
        ),
        (
            r#"{"id": 9, "multi": true, "legs": [{"tag": "Y", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "the rule itself has no multi",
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
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "field", "ct": ["a"]}], "match": [{"op": "pm", "v": "a"}]}"#,
            "where.ct, where.ext: not for field",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "file_name", "ext": ["a"]}], "match": [{"op": "pm", "v": "a"}]}"#,
            "where.ct, where.ext: not for file_name",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "file", "ext": [""]}], "match": [{"op": "pm", "v": "a"}]}"#,
            "where.ext",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "file", "ct": ["a"], "class": ["zip"]}], "scope": "whole", "tf": ["lowercase"], "match": [{"op": "pm", "v": "a"}]}"#,
            "scope whole: no where.ct",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "when": {"media": ["a*b"]}}"#,
            "a * only at the ends",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "when": {"media_not": ["*"]}}"#,
            "a * only at the ends",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "when": {"media": ["text/plain; x"]}}"#,
            "a type ends before that",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "when": {"media": []}}"#,
            "when.media",
        ),
        (
            r#"{"id": 9, "tag": "X", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}], "when": {"method": [""]}}"#,
            "when.method",
        ),
        (
            r#"{"id": 9, "legs": [{"tag": "Y", "when": {"zzz": 1}, "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "when: unknown field zzz",
        ),
        (
            r#"{"id": 9, "legs": [{"tag": "Y", "when": {"ct": ["a"]}, "where": [{"t": "file"}], "scope": "whole", "tf": ["lowercase"], "match": [{"op": "pm", "v": "abcde"}]}]}"#,
            "no when in a leg",
        ),
        (
            r#"{"id": 9, "legs": [{"tag": "Y", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}, {"where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}]}"#,
            "no tag",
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
            r#"{"version": 1, "engine_min": 99, "rules": []}"#,
            "engine_min 99",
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
    assert!(set.summary().starts_with("engine=20 sha256="));
}

/// `mode` and `hold` are CFM's; a rule at `disabled` is read like any other, and not run.
#[test]
fn modes() {
    let rule = |id: u32, more: &str| {
        format!(r#"{{"id": {id}, "tag": "T", "where": [{{"t": "header", "key": "x-a"}}], {more} "match": [{{"op": "eq", "v": "x"}}]}}"#)
    };
    let load = |rules: &[String]| RuleSet::load(file(&rules.iter().map(|r| &r[..]).collect::<Vec<_>>()).as_bytes());
    let hs: &[(&[u8], &[u8])] = &[(b"X-A", b"x")];
    let ids = |set: &RuleSet| -> Vec<u32> {
        let q = Request {
            method: b"GET",
            headers: hs,
            raw: b"",
            body_len: 0,
            body: Body::Other,
            body_status: BodyStatus::Ok,
            whole: None,
        };
        set.eval(&q).0.iter().map(|h| h.id).collect()
    };
    for m in ["logonly", "challenge_v2", "challenge_click", "block"] {
        let set = load(&[rule(1, &format!(r#""mode": "{m}", "hold": true,"#)), rule(2, r#""hold": false,"#)]);
        assert_eq!(ids(&set), [1, 2], "{}", set.summary());
        assert!(!set.summary().contains("disabled"));
    }
    let more = r#""mode": "block", "modes": {"T": "logonly", "U_1+V:W": "challenge_v2"}, "cfm": {"reason": ["x", 1, null]},"#;
    assert_eq!(ids(&load(&[rule(1, more)])), [1]);
    let off = r#""mode": "disabled","#;
    let set = load(&[rule(1, off), rule(2, ""), rule(3, &format!(r#""phase": "request", {off}"#))]);
    assert_eq!(ids(&set), [2]);
    assert!(set.request.is_empty() && set.disabled == [1, 3] && set.loaded() == 3);
    assert!([1, 3].iter().all(|&i| set.is_disabled(i) && !set.is_loaded(i)) && set.is_loaded(2) && !set.is_disabled(2));
    assert!(set.summary().ends_with(" loaded=3 disabled=1,3"), "{}", set.summary());
    // read before it is left out: an error in it is said, and its id is its own
    let set = load(&[rule(1, r#""mode": "disabled", "rev": "x","#), rule(2, off), rule(2, "")]);
    assert_eq!(set.not_loaded.len(), 2, "{}", set.summary());
    for (more, why) in [
        (r#""mode": "challenge","#, "mode: unknown challenge"),
        (r#""mode": true,"#, "mode: expected a string, not bool"),
        (r#""hold": "yes","#, "hold: expected true or false"),
        (r#""cfm": [],"#, "cfm: expected an object"),
        (r#""modes": {"A": "block"},"#, "modes: 1 to 64 tags, next to a mode"),
        (r#""mode": "block", "modes": {},"#, "modes: 1 to 64 tags, next to a mode"),
        (r#""mode": "block", "modes": {"a": "block"},"#, "modes: by the tag of a hit"),
        (r#""mode": "block", "modes": {"A+": "block"},"#, "modes: by the tag of a hit"),
        (r#""mode": "block", "modes": {"A": "disabled"},"#, "modes: A: logonly, challenge_v2, challenge_click or block"),
        (r#""mode": "block", "modes": {"A": "block", "A": "logonly"},"#, "modes: repeated field A"),
    ] {
        let set = load(&[rule(1, more)]);
        assert_eq!(set.not_loaded, [("1".to_string(), why.to_string())]);
    }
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
            whole: None,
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
    // ... and one after it does not: 402 is not reported, 416 is answered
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
    // parts PHP may read otherwise: a hit in one counts, none is not reported
    let some = |v: &str| {
        let m = format!(r#"{{"op": "pm", "v": "{v}"}}"#);
        hits(&t(r#"{"t": "file"}"#, &m), &mp(b, Body::SomeParts(&ps)))
    };
    assert_eq!(some("hello"), r(r#"{"t": "file"}"#, "hello"));
    assert_eq!(some("zz"), "nr=7");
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

/// The least budget that answers every rule.
fn cost(set: &RuleSet, q: &Request) -> usize {
    (0..1 << 20)
        .find(|&n| set.eval_within(q, n).1.is_empty())
        .unwrap()
}

/// Every kind of work is paid for: 16 a value or operator, and the bytes read.
#[test]
fn what_work_costs() {
    let rule = |t: &str, more: &str| {
        one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "{t}"}}], {more}}}"#
        ))
    };
    let raw = [b'a'; 100];
    let q = req(b"POST", CT_UE, &raw);
    let pm = r#""match": [{"op": "pm", "v": "zz"}]"#;
    assert_eq!(cost(&rule("raw_head", pm), &q), 116);
    // lowercase: the capture once
    let low = format!(r#""tf": ["lowercase"], {pm}"#);
    assert_eq!(cost(&rule("raw_head", &low), &q), 216);
    // a transform, by what its worst byte takes
    let html = format!(r#""tf": ["html_entity"], {pm}"#);
    assert_eq!(cost(&rule("raw_head", &html), &q), 116 + 16 + 1200);
    // many small values: each transform of each has its price
    let many = b"a=b&".repeat(100);
    let tiny = Request {
        body: Body::Form,
        ..req(b"POST", CT_UE, &many)
    };
    let tfs = format!(r#""tf": ["cmdline", "compress_ws"], {pm}"#);
    assert_eq!(
        cost(&rule("field", &tfs), &tiny),
        400 + 100 * (18 + 2 * 19 + 17) + 16
    );
    // rules whose strings are not in the body: one look at it for all of them,
    // beside the budget, then 16 a rule (else each its own)
    let many = |n: i32| {
        let r: Vec<String> = (1..=n)
            .map(|i| format!(r#"{{"id": {i}, "tag": "T", "where": [{{"t": "raw_head"}}], {low}}}"#))
            .collect();
        RuleSet::load(file(&r.iter().map(String::as_str).collect::<Vec<_>>()).as_bytes())
    };
    assert_eq!(cost(&many(2), &q), 2 * 16);
    assert_eq!(cost(&many(400), &q), 400 * 16);
    assert_eq!(cost(&many(400).each_alone(), &q), 100 + 400 * 116);
    let here = req(b"POST", CT_UE, b"zz");
    assert_eq!(cost(&many(2), &here), 2 + 2 * 18);
    // needles inside each other: every match
    let all = r#""match": [{"op": "pm_all", "v": ["a", "aa", "zz"]}]"#;
    assert_eq!(cost(&rule("raw_head", all), &q), 116 + 4 * (100 + 99));
    let eq = r#""match": [{"op": "eq", "v": ["1", "2", "3"]}]"#;
    assert_eq!(cost(&rule("raw_head", eq), &q), 119);
    // ... each up to where it differs
    let long = "a".repeat(1000);
    let eq = format!(r#""match": [{{"op": "eq", "v": ["{long}", "1"]}}]"#);
    assert_eq!(cost(&rule("raw_head", &eq), &q), 116 + 1 + 6 + 1);
    // no transform of an empty value
    let empty = Request {
        body: Body::Form,
        ..req(b"POST", CT_UE, b"a=")
    };
    assert_eq!(cost(&rule("field", &tfs), &empty), 2 + 16 + 1 + 16);
    // a form: the split, then each pair and its value
    let form = Request {
        body: Body::Form,
        ..req(b"POST", CT_UE, b"ab=cdef&g=h")
    };
    assert_eq!(
        cost(&rule("field", pm), &form),
        11 + (16 + 6) + (16 + 4) + (16 + 2) + (16 + 1)
    );
    // a part, of either kind
    let b = b"--b\r\n\r\nabcdef";
    let ps = [part(true, "f", b, b"abc"), part(false, "t", b, b"def")];
    let mp = mp(b, Body::Parts(&ps));
    assert_eq!(cost(&rule("file", pm), &mp), 16 + 16 + 3 + 16);
}

#[test]
fn an_unread_all_of_is_no_match() {
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "x"}],
        "all_of": [{"where": [{"t": "field"}], "match": [{"op": "pm", "v": "y"}]}]}"#,
    );
    assert_eq!(hits(&set, &mp(b"--b x", Body::Unread)), "nr=7");
    assert_eq!(hits(&set, &mp(b"--b x", Body::Other)), "");
}

/// Fewer bytes kept than a part target reads: not reported, whatever parts
/// were found in them.
#[test]
fn a_part_target_needs_its_bytes() {
    let b = b"--b\r\n\r\nabcdef";
    let ps = [part(true, "up", b, b"abcdef")];
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "file"}], "raw_max": 100, "match": [{"op": "pm", "v": "zz"}]}"#,
    );
    let mut q = mp(b, Body::Parts(&ps));
    assert_eq!(hits(&set, &q), "");
    q.body_len = 99;
    assert_eq!(hits(&set, &q), "nr=7");
    // a part that starts where the bytes read end is not one of them
    let neg = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "file"}], "raw_max": 7, "match": [{"op": "eq", "v": "zz", "negate": true}]}"#,
    );
    assert_eq!(hits(&neg, &mp(b, Body::Parts(&ps))), "");
}

/// `head` is how far `raw` reads and `raw_max` how far the parts lie, in one
/// condition too.
#[test]
fn raw_and_parts_in_one_condition() {
    let b = b"--b\r\n\r\nabcdef";
    let ps = [part(true, "up", b, b"abcdef")];
    let r = |head: u32, max: u32, v: &str| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "raw"}}, {{"t": "file"}}], "head": {head}, "raw_max": {max},
            "match": [{{"op": "eq", "v": "{v}"}}]}}"#
        ));
        assert_eq!(set.needs(b"POST", CT_MP).capture as u32, head.max(max));
        hits(&set, &mp(b, Body::Parts(&ps)))
    };
    assert_eq!(r(6, 100, "abcdef"), "7:T;t=file;k=up;o=7;past=0");
    assert_eq!(r(100, 7, "abcdef"), "");
    assert_eq!(r(3, 7, "--b"), "7:T;t=raw;o=0;past=0");
}

#[test]
fn a_leg_keeps_its_tag() {
    let set = one(
        r#"{"id": 7, "legs": [{"tag": "MINE", "where": [{"t": "raw_head"}], "match": [{"op": "check", "v": "php_file_start"}]}]}"#,
    );
    assert_eq!(
        hits(&set, &mp(b"<?php", Body::Other)),
        "7:MINE;t=raw_head;o=0;past=0"
    );
}

/// The bytes read may end inside a pair: a name cut there is no name.
#[test]
fn a_cut_field_name_is_not_one() {
    let r = |body: &'static [u8], max: usize, part: &str, v: &str| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "field", "part": "{part}"}}], "raw_max": {max},
            "match": [{{"op": "eq", "v": "{v}"}}]}}"#
        ));
        hits(
            &set,
            &Request {
                body: Body::Form,
                ..req(b"POST", CT_UE, body)
            },
        )
    };
    let hit = "7:T;t=field_name;k=cmd;o=4;past=0";
    assert_eq!(r(b"a=1&cmdline=5", 7, "name", "cmd"), "");
    assert_eq!(r(b"a=1&cmd=5", 8, "name", "cmd"), hit);
    // the whole body: a name without a value is one
    assert_eq!(r(b"a=1&cmd", 7, "name", "cmd"), hit);
    // a value cut there may be more than what is read of it
    assert_eq!(r(b"a=1&b=cmdline", 9, "value", "cmd"), "nr=7");
    assert_eq!(r(b"a=1&b=cmdline", 9, "value", "md"), "");
    assert_eq!(r(b"a=1&b=cmdline", 9, "value", "cmdline"), "nr=7");
    assert_eq!(
        r(b"a=1&b=cmd&c=d", 9, "value", "cmd"),
        "7:T;t=field;k=b;o=6;past=0"
    );
}

/// As the Lua and PHP see them: no white space around a value.
#[test]
fn header_values_are_trimmed() {
    let r = |name: &str, v: &[u8]| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "header", "key": "{name}"}}], "match": [{{"op": "eq", "v": "evil"}}]}}"#
        ));
        let hs = [
            (name.as_bytes(), &b" \t"[..]),
            (name.as_bytes(), v),
            (name.as_bytes(), b"evil"),
        ];
        let q = Request {
            headers: &hs[..2],
            ..req(b"POST", &[], b"")
        };
        !hits(&set, &q).is_empty()
    };
    assert!(r("x-a", b"evil") && r("x-a", b"\t evil \t"));
    assert!(!r("x-a", b"\x0bevil") && !r("x-a", b"ev il"));
    // the smuggling rules read these two as sent
    assert!(!r("Content-Length", b"evil\t") && !r("transfer-encoding", b"evil"));
    let set = RuleSet::load(file(&[R402]).as_bytes());
    let hs: [(&[u8], &[u8]); 1] = [(b"Content-Type", b"\tMultipart/Form-Data; boundary=b\t")];
    assert!(set.needs(b"POST", &hs).parts);
}

/// `when.ct`: each rule its own strings, found together.
#[test]
fn each_rule_its_content_types() {
    let rules: Vec<String> = [r#"["json", "form"]"#, r#"["form-data"]"#, r#"["XML", "form"]"#]
        .iter()
        .enumerate()
        .map(|(i, c)| {
            format!(
                r#"{{"id": {}, "tag": "T", "where": [{{"t": "raw_head"}}], "match": [{{"op": "pm", "v": "x"}}], "when": {{"ct": {c}}}}}"#,
                i + 1
            )
        })
        .collect();
    let set = RuleSet::load(file(&rules.iter().map(String::as_str).collect::<Vec<_>>()).as_bytes());
    let r = |ct: &[u8]| -> Vec<u32> {
        let hs = [(&b"Content-Type"[..], ct)];
        let q = req(b"POST", &hs, b"x");
        set.eval(&q).0.iter().map(|h| h.id).collect()
    };
    assert_eq!(r(b"multipart/Form-Data"), [1, 2, 3]);
    assert_eq!(r(b"application/x-www-form-urlencoded"), [1, 3]);
    assert_eq!(r(b"application/json"), [1]);
    assert_eq!(r(b"text/xml"), [3]);
    assert!(r(b"text/plain").is_empty() && r(b"").is_empty());
}

/// The type PHP reads, whole and with a `*`, and none.
#[test]
fn media_types() {
    let r = |when: &str, cts: &[&str]| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "raw_head"}}], "match": [{{"op": "pm", "v": "x"}}], "when": {{{when}}}}}"#
        ));
        let hs: Vec<(&[u8], &[u8])> = cts
            .iter()
            .map(|c| (&b"Content-Type"[..], c.as_bytes()))
            .collect();
        !hits(&set, &req(b"POST", &hs, b"x")).is_empty()
    };
    let json = r#""media": ["Text/JSON"]"#;
    for ct in ["text/json", " TEXT/json ;a", "text/json,b", "text/json b"] {
        assert!(r(json, &[ct]), "{ct}");
    }
    for ct in [
        "text/jsonp",
        "x-text/json",
        "a;text/json",
        "text/json\tb",
        "",
    ] {
        assert!(!r(json, &[ct]), "{ct}");
    }
    // the first line that says something
    assert!(r(json, &["", "text/json", "b"]) && !r(json, &["b", "text/json"]));
    for (m, yes, no) in [
        ("*json", "a+json", "json+a"),
        ("json*", "json+a", "a+json"),
        ("*json*", "a+json+b", "jso"),
    ] {
        let when = |k: &str| format!(r#""{k}": ["zz", "{m}"]"#);
        assert!(
            r(&when("media"), &[yes]) && !r(&when("media"), &[no]),
            "{m}"
        );
        assert!(
            !r(&when("media_not"), &[yes]) && r(&when("media_not"), &[no]),
            "{m}"
        );
        assert!(!r(&when("media"), &[]) && r(&when("media_not"), &[]), "{m}");
    }
    // `""`: no Content-Type, alone or beside others
    for k in ["media", "ct"] {
        for l in [r#"[""]"#, r#"["", "text/"]"#, r#"["text/", ""]"#] {
            let when = format!(r#""{k}": {l}"#);
            assert!(
                r(&when, &[]) && r(&when, &["", " "]) && !r(&when, &["a/b"]),
                "{when}"
            );
            assert_eq!(r(&when, &["text/"]), l.contains("text"), "{when}");
        }
    }
    assert!(!r(r#""media_not": [""]"#, &[]) && r(r#""media_not": [""]"#, &["a"]));
    // each of them has to hold
    let all = r#""media": ["*json"], "media_not": ["a/*"], "ct": ["utf"]"#;
    assert!(r(all, &["b/json; utf"]));
    assert!(!r(all, &["a/json; utf"]) && !r(all, &["b/json"]) && !r(all, &["b/x; utf"]));
}

/// A leg for some requests, and the tag of one without its own.
#[test]
fn a_legs_when_and_tag() {
    let set = one(
        r#"{"id": 7, "tag": "RULES", "when": {"method": ["POST"]}, "legs": [
        {"when": {"ct": ["json"]}, "where": [{"t": "raw"}], "head": 9, "match": [{"op": "check", "v": "php_file_start"}]},
        {"when": {"method": ["PUT"]}, "where": [{"t": "file"}], "match": [{"op": "pm", "v": "x"}]},
        {"tag": "OWN", "when": {"media": ["a/*"]}, "where": [{"t": "raw"}], "head": 300, "match": [{"op": "check", "v": "php_file_start"}]},
        {"when": {"media": ["a/*", "b"]}, "where": [{"t": "raw"}], "head": 20, "match": [{"op": "pm", "v": "x"}]}]}"#,
    );
    let r = |m: &'static [u8], ct: &'static [u8], body: &'static [u8]| {
        let hs = [(&b"Content-Type"[..], ct)];
        hits(&set, &req(m, &hs, body))
    };
    let suffix = "7:PHP_FILE;t=raw;o=0;past=0";
    assert_eq!(r(b"POST", b"a/json", b"<?php x"), suffix);
    assert_eq!(r(b"POST", b"a/b", b"<?php x"), "7:OWN;t=raw;o=0;past=0");
    assert_eq!(r(b"POST", b"a/json", b"1x"), "7:RULES;t=raw;o=1;past=0");
    assert_eq!(r(b"POST", b"b", b"<?php x"), "7:RULES;t=raw;o=6;past=0");
    // no leg is for these: nothing is read for them
    for (m, ct) in [(&b"POST"[..], &b"c"[..]), (b"PUT", b"a/json")] {
        assert_eq!(r(b"POST", b"c", b"<?php x"), "");
        let hs = [(&b"Content-Type"[..], ct)];
        assert_eq!(set.needs(m, &hs), Needs::default());
    }
    // ... and only what the legs that are read
    let needs = |ct: &'static [u8]| {
        let n = set.needs(b"POST", &[(b"Content-Type", ct)]);
        (n.capture, n.parts)
    };
    assert_eq!(needs(b"json"), (9, false));
    assert_eq!(needs(b"b"), (20, false));
    assert_eq!(needs(b"a/json"), (300, false));
}

/// What a file says it is: its type holds one, its name ends in one.
#[test]
fn files_by_type_and_name() {
    let r = |of: &str, ct: &'static [u8], name: &'static [u8]| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "file", {of}}}], "match": [{{"op": "pm", "v": "x"}}]}}"#
        ));
        let part = |file| Part {
            file,
            name: b"f",
            filename: name,
            ct,
            class: "text",
            start: 0,
            end: 1,
        };
        let ask = |ps: &[Part]| !hits(&set, &mp(b"x", Body::Parts(ps))).is_empty();
        assert!(!ask(&[part(false)]));
        ask(&[part(true)])
    };
    let ct = r#""ct": ["zz", "Image/"]"#;
    assert!(r(ct, b"image/png", b"") && r(ct, b"x-IMAGE/", b"a"));
    assert!(!r(ct, b"image", b"image/") && !r(ct, b"", b"a.png"));
    let ext = r#""ext": [".zz", ".PnG"]"#;
    assert!(r(ext, b"", b"a.pNg") && r(ext, b"", b".png"));
    assert!(!r(ext, b".png", b"png") && !r(ext, b"", b"a.png ") && !r(ext, b"", b""));
    let both = r#""ct": ["image/"], "ext": [".png"], "class": ["text"]"#;
    assert!(r(both, b"image/a", b"a.png"));
    assert!(!r(both, b"image/a", b"a") && !r(both, b"a", b"a.png"));
    assert!(!r(&both.replace("text", "zip"), b"image/a", b"a.png"));
}

/// A file's needles are bounded together, so no file exhausts a `-t`.
#[test]
fn needles_are_bounded() {
    let big = |id: u32| {
        let v: Vec<String> = (0..500).map(|i| format!("\"{i:0>1000}\"")).collect();
        format!(
            r#"{{"id": {id}, "tag": "T", "where": [{{"t": "raw_head"}}], "match": [{{"op": "pm", "v": [{}]}}]}}"#,
            v.join(",")
        )
    };
    let set = RuleSet::load(file(&[&big(1), &big(2), &big(3), R416]).as_bytes());
    assert!(set.is_loaded(1) && set.is_loaded(2) && !set.is_loaded(3) && set.is_loaded(416));
    assert_eq!(
        set.not_loaded,
        [(
            "3".to_string(),
            "pm: the file's strings pass 1048576 bytes".to_string()
        )]
    );
    // a window over the most a rule may keep: a part needs a raw_max
    let r = |more: &str| {
        let f = format!(
            r#"{{"version": 1, "window": 2097152, "rules": [{{"id": 1, "tag": "T", "where": [{{"t": "file"}}]{more}, "match": [{{"op": "pm", "v": "x"}}]}}]}}"#
        );
        RuleSet::load(f.as_bytes()).is_loaded(1)
    };
    assert!(!r("") && r(r#", "raw_max": 1048576"#));
}

/// ... and so is the memory of what is made of them, whatever their shape.
#[test]
fn matchers_are_bounded() {
    let rules = |n: u32, ops: usize, needles: usize, len: usize| {
        let mut x = 0x9E3779B97F4A7C15u64;
        let mut needle = || {
            let mut s = String::new();
            while s.len() < len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                s.push(
                    char::from_u32(0x21 + (x % 0x700) as u32)
                        .filter(|c| *c != '"' && *c != '\\')
                        .unwrap_or('_'),
                );
            }
            format!("\"{s}\"")
        };
        let v: Vec<String> = (1..=n)
            .map(|id| {
                let m: Vec<String> = (0..ops)
                    .map(|_| {
                        let v: Vec<String> = (0..needles).map(|_| needle()).collect();
                        format!(r#"{{"op": "pm", "v": [{}]}}"#, v.join(","))
                    })
                    .collect();
                format!(
                    r#"{{"id": {id}, "tag": "T", "where": [{{"t": "raw_head"}}], "match": [{}]}}"#,
                    m.join(",")
                )
            })
            .collect();
        RuleSet::load(file(&v.iter().map(String::as_str).collect::<Vec<_>>()).as_bytes())
    };
    // CFM's whole WAF and more, in needles of its size: all of it
    assert!(rules(400, 2, 20, 12).not_loaded.is_empty());
    // a file of nothing but short needles, over and over: the start of it
    let set = rules(300, 1, 1000, 2);
    assert!(set.is_loaded(1) && !set.is_loaded(300));
    let why = &set.not_loaded.last().unwrap().1;
    assert_eq!(why, "pm: the file's rules pass 67108864 bytes of memory");
}

/// Looking a header up is paid for, its white space too.
#[test]
fn header_lookups_are_paid() {
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "header", "key": "x-a"}], "match": [{"op": "pm", "v": "zz"}]}"#,
    );
    let tabs = [b'\t'; 1000];
    let hs: [(&[u8], &[u8]); 3] = [(b"A", b"b"), (b"X-A", &tabs), (b"X-A", b"abc")];
    let q = Request {
        headers: &hs,
        ..req(b"POST", &[], b"")
    };
    assert_eq!(cost(&set, &q), 3 * 2 + 1000 + 16 + 3);
}

#[test]
fn a_body_status_not_known_is_unread() {
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "body_status"}], "match": [{"op": "eq", "v": "malformed"}]}"#,
    );
    let mut q = req(b"POST", CT_MP, b"x");
    assert_eq!(hits(&set, &q), "");
    q.body_status = BodyStatus::Unread;
    assert_eq!(hits(&set, &q), "nr=7");
}

/// A rule on the header `x-a`, asked about one value.
fn on_value(more: &str, value: &[u8]) -> String {
    let set = one(&format!(
        r#"{{"id": 7, "tag": "T", "where": [{{"t": "header", "key": "x-a"}}], {more}}}"#
    ));
    let hs: [(&[u8], &[u8]); 1] = [(b"X-A", value)];
    let q = Request {
        headers: &hs,
        ..req(b"POST", &[], b"")
    };
    hits(&set, &q)
        .replace("7:T;t=header;k=x-a;", "")
        .replace(";past=0", "")
}

#[test]
fn string_operators() {
    let r = |op: &str, v: &str, value: &[u8]| {
        on_value(&format!(r#""match": [{{"op": "{op}", "v": {v}}}]"#), value)
    };
    assert_eq!(r("prefix", r#"["b", "ab"]"#, b"abc"), "o=0");
    assert_eq!(r("prefix", r#""ab""#, b"xab"), "");
    assert_eq!(r("prefix", r#""abc""#, b"ab"), "");
    assert_eq!(r("suffix", r#"[".php", ".phtml"]"#, b"a.phtml"), "o=1");
    assert_eq!(r("suffix", r#"".php""#, b"a.php.jpg"), "");
    assert_eq!(r("suffix", r#"".php""#, b"php"), "");
    assert_eq!(r("byte_range", r#""9, 10,13 , 32-126""#, b"a\tb"), "");
    assert_eq!(
        r("byte_range", r#""9, 10,13 , 32-126""#, b"a\tb\x7fc"),
        "o=3"
    );
    assert_eq!(r("byte_range", r#""0-255""#, b"\0\xff"), "");
    assert_eq!(r("byte_range", r#""1""#, b""), "");
    // these two take no `v`
    let v = |op: &str, value: &[u8]| on_value(&format!(r#""match": [{{"op": "{op}"}}]"#), value);
    assert_eq!(v("validate_utf8", "αβγ €😀".as_bytes()), "");
    assert_eq!(v("validate_utf8", b"ab\xc0\xafc"), "o=2"); // overlong
    assert_eq!(v("validate_utf8", b"ab\xe2\x82"), "o=2");
    assert_eq!(v("validate_urlenc", b"%41%4f%%41"), "o=6");
    assert_eq!(v("validate_urlenc", b"a%4"), "o=1");
    assert_eq!(v("validate_urlenc", b"a%"), "o=1");
    assert_eq!(v("validate_urlenc", b"a%zz"), "o=1");
    assert_eq!(v("validate_urlenc", b"100 a%20b"), "");
    // negated: the value is valid
    let m = r#""match": [{"op": "validate_utf8", "negate": true}]"#;
    assert_eq!(on_value(m, b"ok"), "o=0");
    assert_eq!(on_value(m, b"\xff"), "");
}

#[test]
fn rx_operator() {
    let r = |p: &str, value: &[u8]| {
        on_value(&format!(r#""match": [{{"op": "rx", "v": "{p}"}}]"#), value)
    };
    assert_eq!(
        r(
            r"(?i)system\\s*\\(\\s*\\$_(?:get|post)",
            b"x=SyStem ( $_POST[1])"
        ),
        "o=17"
    );
    // where the match that ends first ends
    assert_eq!(r("ab+c|b", b"xabbbc"), "o=3");
    assert_eq!(r("bb|abb|b+c", b"xabbbc"), "o=4");
    assert_eq!(r("abc|bc|c", b"xabc"), "o=4");
    assert_eq!(r("^b", b"ab"), "");
    assert_eq!(r("^$", b""), "o=0"); // an absent header is ""
    assert_eq!(r("a$", b"ba"), "o=2");
    assert_eq!(r("a$", b"a\n"), ""); // not PCRE's: `$` is the end only
                                     // bytes: `.` is one, whatever its value, but a newline; a class is ASCII
    assert_eq!(r("a.b", b"a\xffb"), "o=3");
    assert_eq!(r("a.b", b"a\nb"), "");
    assert_eq!(r("(?s)a.b", b"a\nb"), "o=3");
    assert_eq!(r("^..$", "é".as_bytes()), "o=2");
    assert_eq!(r(r"^\\w$", "é".as_bytes()), "");
    assert_eq!(r("(?i)É", "é".as_bytes()), ""); // case is ASCII's
    assert_eq!(r("é", "aé".as_bytes()), "o=3");
    assert_eq!(r(r"\\x00\\xff", b"a\0\xff"), "o=3");
    assert_eq!(r(r"\\bor\\b", b"for or"), "o=6");
}

#[test]
fn operators_not_loaded() {
    let c = |rest: &str, why: &str| {
        let set = RuleSet::load(file(&[&format!(r#"{{"id": 9, "tag": "X", {rest}}}"#)]).as_bytes());
        assert!(!set.is_loaded(9), "{rest}: loaded");
        let got = &set.not_loaded[0].1;
        assert!(got.contains(why), "{rest}: {got:?}");
    };
    let h = r#""where": [{"t": "header", "key": "a"}]"#;
    let m = |op: &str| format!(r#"{h}, "match": [{op}]"#);
    c(&m(r#"{"op": "rx", "v": "a("}"#), "rx: unclosed group");
    c(
        &m(r#"{"op": "rx", "v": "(a)\\1"}"#),
        "rx: backreferences are not supported",
    );
    c(&m(r#"{"op": "rx", "v": "a(?=b)"}"#), "rx: look-around");
    c(&m(r#"{"op": "rx", "v": "(?u)\\w"}"#), "rx: ");
    c(&m(r#"{"op": "rx", "v": ""}"#), "rx: a pattern of 1 to 4096");
    c(
        &m(r#"{"op": "rx", "v": ["a", "b"]}"#),
        "rx: expected a string",
    );
    c(
        &m(r#"{"op": "rx", "v": "((a{99}){99}){99}"}"#),
        "exceeded limit",
    );
    c(
        &m(&format!(
            r#"{{"op": "rx", "v": "{}a{}"}}"#,
            "(".repeat(60),
            ")".repeat(60)
        )),
        "rx: ",
    );
    for v in ["", "1,", "256", "-1", "5-1", "a", "+1", "1 - 5", "1-2-3"] {
        c(
            &m(&format!(r#"{{"op": "byte_range", "v": "{v}"}}"#)),
            "byte_range: ",
        );
    }
    c(
        &m(r#"{"op": "validate_utf8", "v": "x"}"#),
        "validate_utf8: takes no v",
    );
    c(&m(r#"{"op": "prefix"}"#), "no v");
    c(&m(r#"{"op": "prefix", "v": [""]}"#), "prefix: ");
    c(
        &format!(r#"{h}, "tf": ["lua"], "match": [{{"op": "pm", "v": "a"}}]"#),
        "tf: unknown lua",
    );
    c(
        &format!(r#"{h}, "multi": 1, "match": [{{"op": "pm", "v": "a"}}]"#),
        "multi: expected a bool",
    );
    // the first bytes of a value have no end
    c(
        &format!(r#"{h}, "head": 9, "match": [{{"op": "suffix", "v": "a"}}]"#),
        "suffix: not with a head",
    );
    c(
        &format!(r#"{h}, "head": 9, "match": [{{"op": "rx", "v": "(?m)a$|b"}}]"#),
        "rx: no $",
    );
    c(
        r#""where": [{"t": "raw_head"}], "match": [{"op": "rx", "v": "a\\z"}]"#,
        "rx: no $",
    );
}

/// What a value cut where the bytes read end says, and what it does not.
#[test]
fn values_cut_at_the_window() {
    let r = |op: &str, value: &str, max: usize| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "field"}}], "raw_max": {max}, "match": [{op}]}}"#
        ));
        let body = format!("b={value}");
        let form = Request {
            body: Body::Form,
            ..req(b"POST", CT_UE, body.as_bytes())
        };
        // the same value, as a part
        let ps = [Part {
            file: false,
            name: b"b",
            filename: b"",
            ct: b"",
            class: "",
            start: 2,
            end: body.len(),
        }];
        let a = hits(&set, &form);
        assert_eq!(
            a,
            hits(&set, &mp(body.as_bytes(), Body::Parts(&ps))),
            "{op} {value}"
        );
        a
    };
    let hit = "7:T;t=field;k=b;o=2;past=0";
    for (op, value, max, want) in [
        (
            r#"{"op": "suffix", "v": "cd"}"#,
            "abcd",
            6,
            "7:T;t=field;k=b;o=4;past=0",
        ),
        (r#"{"op": "suffix", "v": "cd"}"#, "abcdef", 6, "nr=7"),
        (
            r#"{"op": "suffix", "v": "cd", "negate": true}"#,
            "abcdcd",
            6,
            "nr=7",
        ),
        (r#"{"op": "rx", "v": "d$"}"#, "abcdef", 6, "nr=7"),
        (
            r#"{"op": "rx", "v": "^abcd"}"#,
            "abcdef",
            6,
            "7:T;t=field;k=b;o=6;past=0",
        ),
        (r#"{"op": "prefix", "v": "abcde"}"#, "abcdef", 6, "nr=7"),
        (
            r#"{"op": "prefix", "v": ["ab", "abcde"]}"#,
            "abcdef",
            6,
            hit,
        ),
        (r#"{"op": "prefix", "v": "b"}"#, "abcdef", 6, ""),
        (r#"{"op": "eq", "v": "abcd"}"#, "abcdef", 6, "nr=7"),
        (r#"{"op": "eq", "v": "bc"}"#, "abcdef", 6, ""),
        (
            r#"{"op": "eq", "v": "abcd", "negate": true}"#,
            "abcdef",
            6,
            "nr=7",
        ),
        (r#"{"op": "eq", "v": "abcdef"}"#, "abcdef", 6, "nr=7"),
        // a negation speaks of the whole value; what is there is there
        (
            r#"{"op": "pm", "v": "zz", "negate": true}"#,
            "abcdef",
            6,
            "nr=7",
        ),
        (
            r#"{"op": "pm", "v": "bc", "negate": true}"#,
            "abcdef",
            6,
            "",
        ),
        (
            r#"{"op": "pm_all", "v": ["b", "f"], "negate": true}"#,
            "abcdef",
            6,
            "nr=7",
        ),
        (
            r#"{"op": "rx", "v": "e", "negate": true}"#,
            "abcdef",
            6,
            "nr=7",
        ),
        (r#"{"op": "rx", "v": "c", "negate": true}"#, "abcdef", 6, ""),
        (
            r#"{"op": "byte_range", "v": "97-122", "negate": true}"#,
            "abcd!",
            6,
            "nr=7",
        ),
        (
            r#"{"op": "validate_utf8", "negate": true}"#,
            "abcdef",
            6,
            "nr=7",
        ),
        // what follows decides a look-around at the cut
        (r#"{"op": "rx", "v": "bcd\\B"}"#, "abcdef", 6, "nr=7"),
        (r#"{"op": "rx", "v": "d\\b{end}"}"#, "abcdef", 6, "nr=7"),
        (r#"{"op": "rx", "v": "!\\b"}"#, "abc!ef", 6, "nr=7"),
        (r#"{"op": "rx", "v": "!\\b{start}"}"#, "abc!ef", 6, "nr=7"),
        (r#"{"op": "rx", "v": "bc\\b"}"#, "abcdef", 6, ""),
        (r#"{"op": "rx", "v": "bcd\\b"}"#, "abcdef", 6, "nr=7"),
        // ... and not one in front of a match
        (
            r#"{"op": "rx", "v": "\\babc"}"#,
            "abcdef",
            5,
            "7:T;t=field;k=b;o=5;past=0",
        ),
        // an operator that is false on these bytes decides, wherever it stands
        (
            r#"{"op": "suffix", "v": "cd"}, {"op": "prefix", "v": "x"}"#,
            "abcdef",
            6,
            "",
        ),
        // half a character is no invalid one, nor in the value's middle
        (r#"{"op": "validate_utf8"}"#, "abc€", 6, ""),
        (r#"{"op": "validate_utf8"}"#, "abc€", 7, ""),
        (r#"{"op": "validate_utf8"}"#, "abc€", 8, ""),
    ] {
        assert_eq!(r(op, value, max), want, "{op} {value} {max}");
    }
    // `head` cuts too: the value is then its first bytes, but for its encoding
    // and what a pattern sees behind them
    for (p, want) in [
        (r"on\\b", "nr=7"),
        (r"on\\B", "nr=7"),
        (r"ni\\b", ""),
        (r"\\bun", "7:T;t=raw_head;o=253;past=0"),
    ] {
        for (negate, want) in [
            (false, want),
            (true, if want.len() < 9 { want } else { "" }),
        ] {
            let set = one(&format!(
                r#"{{"id": 7, "tag": "T", "where": [{{"t": "raw_head"}}], "match": [{{"op": "rx", "v": "{p}", "negate": {negate}}}]}}"#
            ));
            let body = [&[b' '; 251][..], b"unionized"].concat();
            let want = if negate && want.is_empty() && p == r"ni\\b" {
                "7:T;t=raw_head;o=0;past=0"
            } else {
                want
            };
            assert_eq!(hits(&set, &req(b"POST", &[], &body)), want, "{p} {negate}");
        }
    }
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "raw"}], "head": 5, "match": [{"op": "validate_urlenc"}]}"#,
    );
    assert_eq!(hits(&set, &req(b"POST", &[], b"abc%4f")), "");
    assert_eq!(
        hits(&set, &req(b"POST", &[], b"abc%4")),
        "7:T;t=raw;o=3;past=0"
    );
    assert_eq!(
        hits(&set, &req(b"POST", &[], b"ab%4gf")),
        "7:T;t=raw;o=2;past=0"
    );
}

#[test]
fn transforms_in_order() {
    let r = |tf: &str, op: &str, value: &[u8]| {
        on_value(&format!(r#""tf": [{tf}], "match": [{op}]"#), value)
    };
    let eq = |v: &str| format!(r#"{{"op": "eq", "v": "{v}"}}"#);
    assert_eq!(r(r#""lua_normalize""#, &eq("<?php"), b"%253C%3fPHP"), "o=0");
    assert_eq!(
        r(r#""lua_base64", "lowercase""#, &eq("<?php"), b"PD9QSFA="),
        "o=0"
    );
    // the order counts
    let pm = r#"{"op": "pm", "v": "union"}"#;
    assert_eq!(r(r#""remove_sql_comments""#, pm, b"un/*x*/ion"), "o=0");
    assert_eq!(
        r(
            r#""lua_normalize", "remove_sql_comments""#,
            pm,
            b"un%2f*x*/ion"
        ),
        "o=0"
    );
    assert_eq!(
        r(
            r#""remove_sql_comments", "lua_normalize""#,
            pm,
            b"un%2f*x*/ion"
        ),
        ""
    );
    // where a match stands: in the value while a transform keeps its places ...
    assert_eq!(r(r#""lowercase""#, pm, b"a UNION"), "o=2");
    assert_eq!(r(r#""remove_nulls", "lowercase""#, pm, b"a UNION"), "o=2");
    // ... and at its start once one does not
    assert_eq!(r(r#""remove_nulls", "lowercase""#, pm, b"a \0UNION"), "o=0");
    // what does not decode is no value: a negated operator matches nothing too
    let not = r#"{"op": "pm", "v": "zz", "negate": true}"#;
    assert_eq!(r(r#""lua_base64""#, not, b"abc!"), "");
    assert_eq!(r(r#""lua_base64""#, not, b"abcd"), "o=0");
}

/// A transform on a value cut where the bytes read end.
#[test]
fn transforms_of_a_cut_value() {
    let r = |tf: &str, op: &str, body: &[u8], max: usize| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "field"}}], "raw_max": {max}, "tf": [{tf}], "match": [{op}]}}"#
        ));
        let form = Request {
            body: Body::Form,
            ..req(b"POST", CT_UE, body)
        };
        hits(&set, &form)
    };
    let hit = "7:T;t=field;k=b;o=2;past=0";
    // base64, wherever the cut falls in a group of four
    let pm = r#"{"op": "pm", "v": "<?php"}"#;
    let body = b"b=PD9waHAgc3lzdGVtKCk7ZWNobygpOw";
    for max in 10..body.len() {
        assert_eq!(r(r#""lua_base64""#, pm, body, max), hit, "{max}");
    }
    assert_eq!(r(r#""lua_base64""#, pm, b"b=PD9waHA!AAAA", 12), "");
    // whole, it is `PD9waHA=`: no value yet where the comment is not closed
    let sql = r#""remove_sql_comments", "lua_base64""#;
    assert_eq!(r(sql, pm, b"b=PD9w/*!*/aHA", 10), "nr=7");
    assert_eq!(r(sql, pm, b"b=PD9w/*!*/aHA", 14), hit);
    // what the rest may change
    let html = r#""html_entity""#;
    let neg = r#"{"op": "pm", "v": "x", "negate": true}"#;
    assert_eq!(r(html, neg, b"b=a%26notin;b", 9), "nr=7");
    let eq = r#"{"op": "eq", "v": "ab", "negate": true}"#;
    assert_eq!(r(html, eq, b"b=xyz%26lt;", 9), "nr=7");
    let prefix = r#"{"op": "prefix", "v": "a<"}"#;
    assert_eq!(r(html, prefix, b"b=a%26lt;", 7), "nr=7");
    assert_eq!(r(html, prefix, b"b=a%26lt;&c=", 9), hit);
    // half an escape is not in the value
    let not = r#"{"op": "prefix", "v": "ab%", "negate": true}"#;
    for max in 5..7 {
        assert_eq!(r("", not, b"b=ab%25x", max), "nr=7", "{max}");
    }
    let p = r#"{"op": "prefix", "v": "ab<"}"#;
    assert_eq!(r("", p, b"b=ab%3cx", 6), "nr=7");
    assert_eq!(r("", p, b"b=ab%3cx", 7), hit);
}

/// Lowercase of the body's own bytes is shared between rules; not once another
/// transform changed them.
#[test]
fn transforms_of_the_body() {
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "raw"}], "head": 64, "tf": ["remove_nulls", "lowercase"], "match": [{"op": "pm", "v": "<?php"}]}"#,
    );
    assert_eq!(
        hits(&set, &req(b"POST", &[], b"ab<\0?PHP")),
        "7:T;t=raw;o=0;past=0"
    );
    assert_eq!(
        hits(&set, &req(b"POST", &[], b"ab<?PHP")),
        "7:T;t=raw;o=2;past=0"
    );
    // an encoded pair: its value's place, whatever the transform did
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "field"}], "tf": ["cmdline"], "match": [{"op": "pm", "v": "cat /etc"}]}"#,
    );
    let q = Request {
        body: Body::Form,
        ..req(b"POST", CT_UE, b"a=1&c=c%5Eat+%2Fetc")
    };
    assert_eq!(hits(&set, &q), "");
    let set = one(
        r#"{"id": 7, "tag": "T", "where": [{"t": "field"}], "tf": ["cmdline"], "match": [{"op": "pm", "v": "cat/etc"}]}"#,
    );
    assert_eq!(hits(&set, &q), "7:T;t=field;k=c;o=6;past=0");
}

#[test]
fn multi_reads_every_stage() {
    let r = |multi: bool, tf: &str, ops: &str, value: &[u8]| {
        on_value(
            &format!(r#""multi": {multi}, "tf": [{tf}], "match": [{ops}]"#),
            value,
        )
    };
    let tf = r#""lua_normalize", "remove_nulls", "cmdline""#;
    let pm = |v: &str| format!(r#"{{"op": "pm", "v": "{v}"}}"#);
    // as sent, after the first, after the last
    for (v, multi, last) in [
        ("%41", "o=1", ""),
        ("b;c", "o=4", ""),
        ("b c", "o=0", "o=0"),
    ] {
        assert_eq!(r(true, tf, &pm(v), b"x%41b;c"), multi, "{v}");
        assert_eq!(r(false, tf, &pm(v), b"x%41b;c"), last, "{v}");
    }
    // every operator on the same reading
    assert_eq!(
        r(
            true,
            tf,
            &format!("{}, {}", pm("%41"), pm("b;c")),
            b"x%41b;c"
        ),
        "o=1"
    );
    assert_eq!(
        r(
            true,
            tf,
            &format!("{}, {}", pm("%41"), pm("b c")),
            b"x%41b;c"
        ),
        ""
    );
    // what does not decode was read before it did not
    assert_eq!(r(true, r#""lua_base64""#, &pm("b!"), b"ab!"), "o=1");
    assert_eq!(r(true, r#""lua_base64""#, &pm("zz"), b"ab!"), "");
}

/// Bytes chosen by `seed` from `set`.
fn noise(seed: u64, n: usize, set: &[u8]) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            set[(x >> 33) as usize % set.len()]
        })
        .collect()
}

/// `multi` on a cut value: each reading says for itself whether it knows.
#[test]
fn multi_on_a_cut_value() {
    let r = |tf: &str, op: &str, body: &[u8], max: usize| {
        let set = one(&format!(
            r#"{{"id": 7, "tag": "T", "where": [{{"t": "field"}}], "raw_max": {max}, "multi": true, "tf": [{tf}], "match": [{op}]}}"#
        ));
        let form = Request {
            body: Body::Form,
            ..req(b"POST", CT_UE, body)
        };
        hits(&set, &form)
    };
    let hit = "7:T;t=field;k=b;o=2;past=0";
    let eq = r#"{"op": "eq", "v": "AB"}"#;
    // as sent it may still be `AB`; in lower case it is not
    assert_eq!(r(r#""lowercase""#, eq, b"b=AB", 3), "nr=7");
    assert_eq!(r(r#""lowercase""#, eq, b"b=xB", 3), "");
    // a prefix as sent is one, whatever a transform after it may say
    let prefix = r#"{"op": "prefix", "v": "a\u0000"}"#;
    assert_eq!(r(r#""remove_nulls""#, prefix, b"b=a%00bc", 7), hit);
    assert_eq!(r(r#""remove_nulls""#, prefix, b"b=ab%00c", 7), "nr=7");
}

/// A request cannot make the patterns cost more than their share, nor take the
/// other rules' answers, nor the next request's.
#[test]
fn a_pattern_is_paid_for() {
    let rx = |id: usize, p: &str| {
        format!(
            r#"{{"id": {id}, "tag": "T", "where": [{{"t": "raw"}}], "head": 32768, "match": [{{"op": "rx", "v": "{p}"}}]}}"#
        )
    };
    let mut rules: Vec<String> = (1..=12)
        .map(|i| rx(i, &format!("a[ab]{{{}}}c", 99 + i)))
        .collect();
    // ordinary ones behind them
    rules.push(rx(20, r"(?i)system\\s*\\(\\s*\\$_(?:get|post)"));
    rules.push(
        r#"{"id": 21, "tag": "T", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": "a"}]}"#
            .into(),
    );
    let set = RuleSet::load(file(&rules.iter().map(String::as_str).collect::<Vec<_>>()).as_bytes());
    assert!(set.not_loaded.is_empty(), "{:?}", set.not_loaded);
    // almost every byte makes a state of its own
    let bad = [&b"system ( $_GET["[..], &noise(7, 32768 - 15, b"ab")].concat();
    let good = [&vec![b'x'; 30000][..], &[b'a'; 101], b"c"].concat();
    let started = std::time::Instant::now();
    for _ in 0..20 {
        assert_eq!(
            hits(&set, &req(b"POST", &[], &bad)),
            "nr=1,2,3,4,5,6,7,8,9,10,11,12 20:T;t=raw;o=14;past=0 21:T;t=raw_head;o=2;past=0"
                .replace(
                    "21:T;t=raw_head;o=2;past=0",
                    &format!(
                        "21:T;t=raw_head;o={};past=0",
                        15 + bad[15..].iter().position(|&b| b == b'a').unwrap()
                    )
                )
        );
        // the next one is answered
        let got = hits(&set, &req(b"POST", &[], &good));
        assert!(got.starts_with("1:T;t=raw;o=30102;past=0"), "{got}");
        assert!(!got.contains("nr="), "{got}");
    }
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

/// Whatever one request leaves in a pattern's cache, the next one's answer is
/// the same.
#[test]
fn a_pattern_answers_the_next_request() {
    let p = "(?s)(?:a.{12}|b.{11}){1,9}zz";
    let warm = Rx::new(p).unwrap();
    for i in 1..200u64 {
        // from a hundred bytes to more than fill it
        let mut left = 1 << 19;
        warm.find(&noise(i, i as usize * 100, b"abc"), false, &mut left);
        let next = [noise(i + 999, 300, b"abcxyz"), b"zz".to_vec()].concat();
        let (mut l, mut m) = (1 << 19, 1 << 19);
        assert_eq!(
            warm.find(&next, false, &mut l),
            Rx::new(p).unwrap().find(&next, false, &mut m),
            "{i}"
        );
        // but for the states it finds without their price
        assert!(l + 10_000 >= m, "it cost more: {l} {m}");
    }
    // nor does it decide whether an ordinary value is read at all: a list of
    // words on 32 KB of text, in a new worker
    let words = include_str!("../src/entities.rs");
    let list: Vec<String> = (0..90)
        .map(|i| {
            words[9000 + i * 97..]
                .chars()
                .filter(char::is_ascii_lowercase)
                .take(4 + i % 9)
                .collect()
        })
        .collect();
    let rx = Rx::new(&format!(r"(?i)\b(?:{})\b\s*\(~", list.join("|"))).unwrap();
    let text = &include_bytes!("../../../NATIVE-WAF.md")[..32768];
    let mut left = 1 << 20;
    assert_eq!(rx.find(text, false, &mut left), Found::No);
    assert!(left > 1 << 19, "{left}");
    // what is there already costs nothing, a match and the value's end included
    let rx = Rx::new("a+b|c$").unwrap();
    for v in [&b"xaaab"[..], b"xxc", b"", b"cxa"] {
        let mut left = 1 << 19;
        let first = rx.find(v, false, &mut left);
        assert!(left < 1 << 19 && first != Found::Unread);
        assert_eq!(rx.find(v, false, &mut 0), first);
    }
}

/// The memory of a file's patterns is counted with its automata's.
#[test]
fn patterns_are_bounded() {
    let v: Vec<String> = (1..=400)
        .map(|id| {
            format!(
                r#"{{"id": {id}, "tag": "T", "where": [{{"t": "raw_head"}}], "match": [{{"op": "rx", "v": "(?:a|b){{{id}}}c"}}]}}"#
            )
        })
        .collect();
    let set = RuleSet::load(file(&v.iter().map(String::as_str).collect::<Vec<_>>()).as_bytes());
    // CFM's 137 rules, each with one
    assert!(set.is_loaded(137) && !set.is_loaded(400));
    assert_eq!(
        set.not_loaded.last().unwrap().1,
        "rx: the file's rules pass 67108864 bytes of memory"
    );
}

/// The one look for every rule's strings changes what an answer costs, never
/// the answer: rules put together at random, on bodies made of their strings,
/// whole and cut, against the same rules each on its own.
#[test]
#[rustfmt::skip]
fn strings_looked_up_together_change_no_answer() {
    struct Gen(u64);
    impl Gen {
        fn next(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 33) as usize % n
        }
        fn of<'a, T: ?Sized>(&mut self, s: &[&'a T]) -> &'a T {
            s[self.next(s.len())]
        }
    }
    let mut g = Gen(0x5EED_5EED);
    let words = [
        "<?php", "<?PHP", "<?=", "$_get", "$_GET", "eval(", "ab", "abc", "bcd", "x", "<script", "é", "É",
        "$_g", "et", "<", "?php", "ev%61l(", "<script language=php>", "$t[1].$t[2].$t[3]", "$a='s'.'y';$a(",
        "strrev(hex2bin(GZdecode(", "system(", "new Function(", "((((((((((1111111111111111111111111^1^1^1^1.1.1.1.1.1.1111", &format!("eval($a('{}'", "A".repeat(200)),
        "filename=", "FileName=\"", ".PHP", "a.php\"", "%2ehtaccess", &format!("PK\u{3}\u{4}{}\u{5}\0\0\0a.php", "\0".repeat(22)),
        &format!("PK\u{1}\u{2}{}\u{4}\0{}.pht", "\0".repeat(24), "\0".repeat(16)),
    ];
    fn op(g: &mut Gen, words: &[&str], negate: bool) -> String {
        let v: Vec<String> = (0..1 + g.next(3)).map(|_| format!("\"{}\"", g.of(words))).collect();
        let negate = if negate && g.next(4) == 0 { r#", "negate": true"# } else { "" };
        let v = v.join(",");
        match g.next(20) {
            14 => format!(r#"{{"op": "check", "v": "php_webshell_score"{negate}}}"#),
            15 => format!(r#"{{"op": "check", "v": "obfuscation_score"{negate}}}"#),
            16 => format!(r#"{{"op": "check", "v": "php_numeric_xor"{negate}}}"#),
            17 => format!(r#"{{"op": "check", "v": "multipart_filenames"{negate}}}"#),
            18 => format!(r#"{{"op": "check", "v": "upload_filename"{negate}}}"#),
            19 => format!(r#"{{"op": "check", "v": "zip_php_entry"{negate}}}"#),
            10 => format!(r#"{{"op": "check", "v": "php_char_pool"{negate}}}"#),
            11..=13 => format!(r#"{{"op": "check", "v": "php_decode_chain"{negate}}}"#),
            0 => format!(r#"{{"op": "check", "v": "php_short_echo"{negate}}}"#),
            6 => format!(r#"{{"op": "check", "v": "php_short_tag"{negate}}}"#),
            7 => format!(r#"{{"op": "check", "v": "php_short_tag_code"{negate}}}"#),
            1 => format!(r#"{{"op": "check", "v": "php_opener_loose"{negate}}}"#),
            2 => format!(r#"{{"op": "check", "v": "php_file_start"{negate}}}"#),
            3 => format!(r#"{{"op": "prefix", "v": [{v}]{negate}}}"#),
            4 | 5 => format!(r#"{{"op": "pm_all", "v": [{v}]{negate}}}"#),
            _ => format!(r#"{{"op": "pm", "v": [{v}]{negate}}}"#),
        }
    }
    fn cond(g: &mut Gen, words: &[&str], leg: bool) -> String {
        let t = g.of(&["raw", "raw", "raw_head", "file", "field", "file_name", "header"]);
        let key = match (t, g.next(4)) {
            ("header", _) => r#", "key": "x-a""#,
            ("field", 0) => r#", "part": "name""#,
            ("file", 0) => r#", "ext": [".php"]"#,
            ("file", 1) => r#", "ct": ["image/"], "class_not": ["zip"]"#,
            _ => "",
        };
        let size = [8, 40, 300][g.next(3)];
        let size = match t {
            "raw" => format!(r#", "head": {size}"#),
            "file" | "field" if leg => format!(r#", "raw_max": {size}"#),
            _ => String::new(),
        };
        let tf = g.of(&[
            r#"["lowercase"]"#, r#"["lowercase"]"#, "[]", r#"["php", "lowercase"]"#,
            r#"["remove_nulls", "lowercase"]"#, r#"["lua_normalize"]"#,
        ]);
        let multi = leg && g.next(4) == 0;
        let ops: Vec<String> = (0..1 + g.next(2)).map(|_| op(g, words, !multi)).collect();
        let multi = if multi { r#", "multi": true"# } else { "" };
        format!(r#""where": [{{"t": "{t}"{key}}}], "tf": {tf}, "match": [{}]{size}{multi}"#, ops.join(","))
    }
    let (mut hit, mut unread, mut miss) = (0, 0, 0);
    for _ in 0..400 {
        let rules: Vec<String> = (1..=1 + g.next(6))
            .map(|id| {
                let legs: Vec<String> = (0..1 + g.next(3))
                    .map(|n| {
                        let when = g.of(&[
                            "", "", r#""when": {"media": ["multipart/*"]}, "#, r#""when": {"media_not": ["*data"]}, "#,
                        ]);
                        format!(r#"{{"tag": "L{n}", {when}{}}}"#, cond(&mut g, &words, true))
                    })
                    .collect();
                let all = match g.next(3) {
                    0 => format!(r#", "all_of": [{{{}}}]"#, cond(&mut g, &words, false)),
                    _ => String::new(),
                };
                let when = g.of(&["", "", r#", "when": {"ct": ["multipart"]}"#]);
                format!(r#"{{"id": {id}, "tags": ["T"], "legs": [{}]{all}{when}}}"#, legs.join(","))
            })
            .collect();
        let load = || RuleSet::load(file(&rules.iter().map(String::as_str).collect::<Vec<_>>()).as_bytes());
        let (set, alone) = (load(), load().each_alone());
        assert!(set.not_loaded.is_empty(), "{}", set.summary());
        for _ in 0..100 {
            let mut raw = Vec::new();
            let mut at = Vec::new();
            for _ in 0..1 + g.next(3) {
                raw.extend_from_slice(b"\r\n--b\r\n");
                let from = raw.len();
                raw.extend(std::iter::repeat_n(b'.', [0, 3, 30, 250][g.next(4)]));
                for _ in 0..g.next(5) {
                    raw.extend_from_slice(g.of(&words).as_bytes());
                    raw.extend_from_slice(g.of(&["", " ", "\0", "1"]).as_bytes());
                }
                at.push((from, raw.len(), g.next(2) == 0));
            }
            let form = raw.iter().map(|&b| if b == b'.' { b'&' } else { b }).collect::<Vec<_>>();
            let parts: Vec<Part> = at
                .iter()
                .map(|&(start, end, file)| Part {
                    file,
                    name: b"abc",
                    filename: match (file, start % 2) {
                        (false, _) => b"",
                        (_, 0) => b"<?php",
                        _ => b"<?=.PHP",
                    },
                    ct: if end % 3 == 0 { b"Image/x" } else { b"" },
                    class: "text",
                    start,
                    end,
                })
                .collect();
            let (raw, body): (&[u8], _) = match g.next(6) {
                0 => (&form, Body::Form),
                1 => (&raw, Body::SomeParts(&parts)),
                2 => (&raw, Body::Unread),
                3 => (&raw, Body::Other),
                _ => (&raw, Body::Parts(&parts)),
            };
            let kept = if g.next(3) == 0 { g.next(raw.len() + 1) } else { raw.len() };
            let q = Request {
                method: b"POST",
                headers: &[(b"Content-Type", b"multipart/form-data"), (b"X-A", b"<?php $_GET abc")],
                raw: &raw[..kept],
                body_len: raw.len() as u64,
                body,
                body_status: BodyStatus::Ok,
                whole: None,
            };
            let (hits, nr) = set.eval(&q);
            assert_eq!((&hits, &nr), (&alone.eval(&q).0, &alone.eval(&q).1), "{rules:?} on {raw:?}");
            hit += hits.len();
            unread += nr.len();
            miss += set.rules.len() - hits.len() - nr.len();
            // a budget: never another answer than the whole one, and no fewer
            // than without the look
            let budget = g.next(2000);
            let (some, left) = set.eval_within(&q, budget);
            let (few, most) = alone.eval_within(&q, budget);
            assert!(few.iter().all(|h| some.contains(h)), "{rules:?} on {raw:?}");
            assert!(left.iter().all(|i| most.contains(i)), "{rules:?} on {raw:?}");
            assert!(some.iter().all(|h| hits.contains(h) && !left.contains(&h.id)));
            assert!(hits.iter().all(|h| some.contains(h) || left.contains(&h.id)));
        }
    }
    assert!(hit > 5000 && unread > 5000 && miss > 5000, "{hit} {unread} {miss}");
}

/// A body made of the strings is not walked match by match, and a string that
/// stands past what one rule reads is still not in that rule's value.
#[test]
fn strings_looked_up_together_at_the_edges() {
    let nested: Vec<String> = (2..=64).map(|n| format!("\"{}\"", "a".repeat(n))).collect();
    let pm = format!(
        r#"{{"id": 1, "tag": "A", "where": [{{"t": "raw"}}], "head": 4096, "match": [{{"op": "pm", "v": [{}, "zz"]}}]}}"#,
        nested.join(",")
    );
    let short = r#"{"id": 2, "tag": "B", "where": [{"t": "raw"}], "head": 4, "match": [{"op": "pm", "v": ["zz"]}]}"#;
    let set = RuleSet::load(file(&[&pm, short]).as_bytes());
    let long = [b'a'; 4096];
    assert_eq!(
        hits(&set, &req(b"POST", CT_UE, &long)),
        "1:A;t=raw;o=0;past=0"
    );
    assert_eq!(
        hits(&set, &req(b"POST", CT_UE, b"....zz")),
        "1:A;t=raw;o=4;past=0"
    );
    assert_eq!(
        hits(&set, &req(b"POST", CT_UE, b"..zz")),
        "1:A;t=raw;o=2;past=0 2:B;t=raw;o=2;past=0"
    );
    assert_eq!(hits(&set, &req(b"POST", CT_UE, b"..ZZ")), "");
    // given up on after so many matches, not taken for all there is
    let end = r#"{"id": 3, "tag": "C", "where": [{"t": "raw"}], "head": 4096, "match": [{"op": "pm_all", "v": ["zz", "a"]}]}"#;
    let set = RuleSet::load(file(&[&pm, end]).as_bytes());
    let long = [&[b'a'; 4094][..], b"zz"].concat();
    assert_eq!(
        hits(&set, &req(b"POST", CT_UE, &long)),
        "1:A;t=raw;o=0;past=0 3:C;t=raw;o=0;past=0"
    );
}
