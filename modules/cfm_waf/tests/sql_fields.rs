//! CFM's rule 454 and the text it reads, `sql_fields`: every field alone, without SQL's comments.
use cfm_waf::{Asked, RuleSet};

const RULE: &str = include_str!("fixtures/rule-454.json");
const FORM: &str = "application/x-www-form-urlencoded";
const UNION: &str = "1 UNION SELECT a,b FROM t";

fn load() -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "engine_min": 1, "window": 32768, "rules": [{RULE}]}}"#).as_bytes());
    assert_eq!((s.error.as_ref(), s.request.len()), (None, 1), "{}", s.summary());
    s
}

fn ask(s: &RuleSet, method: &str, query: &str, ct: &str, body: &str, budget: usize) -> String {
    let headers: &[(&[u8], &[u8])] = &[(b"Content-Type", ct.as_bytes())];
    let q = Asked {
        method: method.as_bytes(), uri: Some(b"/x"), raw_uri: Some(b"/x"), query: Some(query.as_bytes()), headers,
        body: Some(body.as_bytes()), body_budget: budget, ..Asked::default()
    };
    let a = s.ask(&q);
    assert!(a.unread.is_empty(), "{:?}", a.unread);
    a.hits.first().map_or("-".into(), |h| h.tag.to_string())
}

fn encoded(s: &str) -> String {
    s.bytes().map(|c| if c.is_ascii_alphanumeric() { char::from(c).to_string() } else { format!("%{c:02X}") }).collect()
}

/// The fields as each type of body has them.
fn sent(fields: &[(&str, &str)]) -> Vec<(&'static str, &'static str, String, String)> {
    let form = fields.iter().map(|(n, v)| format!("{n}={}", encoded(v))).collect::<Vec<_>>().join("&");
    let quoted = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
    let json = format!("{{{}}}", fields.iter().map(|(n, v)| format!("\"{n}\": \"{}\"", quoted(v))).collect::<Vec<_>>().join(", "));
    let part = |(n, v): &(&str, &str)| format!("--XbX\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\n{v}\r\n");
    let parts = fields.iter().map(part).collect::<String>() + "--XbX--\r\n";
    let xml = fields.iter().map(|(n, v)| format!("<{n}>{v}</{n}>")).collect();
    vec![
        ("GET", "", form.clone(), String::new()),
        ("POST", FORM, String::new(), form),
        ("POST", "application/json", String::new(), json.clone()),
        ("POST", "text/plain", String::new(), json),
        ("POST", "multipart/form-data; boundary=XbX", String::new(), parts),
        ("POST", "text/xml", String::new(), xml),
    ]
}

/// xorshift: the same numbers each time.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// What one field holds is found whatever stands in the others, in each type of body.
#[test]
fn each_field_alone() {
    let s = load();
    let found = [
        (UNION, "UNION"), ("1' union all select 1,2", "UNION"), ("(1) union distinct (select 1)", "UNION"), ("1 or 1=1", "WORDS"), ("x' and sleep(5)", "BLIND"),
        ("1,sleep(5)", "CALL"), ("extractvalue(1,2)", "BLIND"),
    ];
    let bits = ["/", "*", "-", "#", " ", "\n", "'", "\"", "\\", "&", "=", "a", "1", "!", "{", "[", ";", "%", "+", "(", ")"];
    let mut dice = Dice(0x2027_0101);
    let mut read = 0;
    for _ in 0..6000 {
        let mut others = || (0..dice.below(9)).map(|_| bits[dice.below(bits.len())]).collect::<String>();
        let (before, behind) = (others(), others());
        let (sql, want) = found[dice.below(found.len())];
        for (method, ct, query, body) in sent(&[("first", &before), ("id", sql), ("last", &behind)]) {
            // (XML has its own marks, and the other text is empty where nothing opens a comment)
            let marked = [&before, &behind].iter().any(|v| v.contains(['&', '<', '"', '\\']));
            let opens = [&before, &behind].iter().any(|v| ["--", "/*", "#"].iter().any(|o| v.contains(o)));
            if !opens || (ct == "text/xml" && marked) {
                continue;
            }
            read += 1;
            assert_eq!(ask(&s, method, &query, ct, &body, 32_768), want, "{method} {ct} {query}{body}");
        }
    }
    assert!(read > 5000, "{read}");
}

/// Comments inside a field, and a field that is JSON.
#[test]
fn comments_in_a_field() {
    let s = load();
    for (v, want) in [
        ("1 union/**/select a", "UNION"), ("1/*a*/union/*b*/select a", "UNION"), ("1 union-- a\nselect a", "UNION"), ("1 /*!50000union*/ /*!50000select*/ a", "UNION"),
        ("1/*a*/and/*b*/sleep(5)", "BLIND"), ("1 and extractvalue/**/(1,2)", "BLIND"),
        ("{\"a\": [1, \"1 union/**/select a\"]}", "UNION"), ("[{\"a\": \"{\\\"b\\\": \\\"1 union/**/select a\\\"}\"}]", "UNION"),
        // no SQL without the comment, and what people send
        ("1 -- union select", "-"), ("1 /* union select */", "-"), ("1 unionx/**/select a", "-"),
        ("<!-- wp:group {\"c\":\"var(--wp--preset--color--x)\"} --> We select one of the union's tents -- Nikos <!-- /wp:group -->", "-"),
        ("<!-- a --> Local 12 Union Selects New President. Article 7 union selection", "-"),
        ("/* a */ .x{color:#fff}\n/* union */ .y{} /* select */", "-"), ("Call me -- after 5 -- or select the union option", "-"),
    ] {
        for (method, ct, query, body) in sent(&[("content", v), ("n", "1")]) {
            assert_eq!(ask(&s, method, &query, ct, &body, 32_768), want, "{method} {ct} {query}{body}");
        }
    }
    // the body of no POST is not read, as by the rules beside it; all that is held of a POST's is, whatever the others read of it
    let long = format!("p={}&id={}", "x".repeat(20_000), encoded("1 union/**/select a"));
    assert_eq!(ask(&s, "DELETE", "", FORM, &long, 32_768), "-");
    assert_eq!(ask(&s, "POST", "", FORM, &long, 8192), "UNION");
    assert_eq!(ask(&s, "POST", &long, FORM, "a=1", 32_768), "UNION");
}

/// Whatever is sent: read in time, and answered.
#[test]
fn what_it_costs_at_worst() {
    let s = load();
    for w in ["/*", "*/", "--", "-- ", "/*!", "/*!*/", "/*!1*/", "\"--", "\\\"/*", "&a=--", "<--", "/*!1/*", "/**/(", "#\n", "a#", "{\"a\":\"", "[\"[\\\"",  "%2F%2A", "-", "/", "--\n", "\"", "&"] {
        let body = w.repeat(32_768 / w.len());
        for ct in [FORM, "application/json", "text/plain", "multipart/form-data; boundary=-"] {
            let started = std::time::Instant::now();
            ask(&s, "POST", &body[..8000], ct, &body, 32_768);
            assert!(started.elapsed().as_millis() < 100, "{w:?} {ct}: {:?}", started.elapsed());
        }
    }
}
