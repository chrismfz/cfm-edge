//! What the tests of whole rules share: a request as the module gives it to the
//! engine, and as `lua_twins.lua` reads it.
use cfm_body::markers::Needles;
use cfm_body::{Encoding, Limits, Policy, Scanner};
use cfm_waf::{Body, BodyStatus, Part, Request, RuleSet};

/// A rule's name in `lua_twins.lua`, and its line in the rules file.
pub type Rule = (&'static str, &'static str);

pub struct Twins {
    sets: Vec<(&'static str, RuleSet)>,
    needles: Needles,
}

impl Twins {
    pub fn new(rules: &[Rule]) -> Twins {
        let load = |(name, rule): &Rule| {
            let f = format!(r#"{{"version": 1, "window": 32768, "rules": [{rule}]}}"#);
            let set = RuleSet::load(f.as_bytes());
            assert!(
                set.error.is_none() && set.not_loaded.is_empty(),
                "{}",
                set.summary()
            );
            (*name, set)
        };
        Twins {
            sets: rules.iter().map(load).collect(),
            needles: Needles::new(),
        }
    }

    /// The hit's tag; `nil`, or `nr` (it could not say).
    pub fn ask(&self, name: &str, cts: &[&str], body: &[u8]) -> String {
        let set = &self.sets.iter().find(|r| r.0 == name).unwrap().1;
        // the lines joined, as the module gives them to the scanner
        let trimmed: Vec<&str> = cts.iter().map(|c| c.trim_matches([' ', '\t'])).collect();
        let ct = trimmed.join(", ");
        let mut s = Scanner::new(
            &self.needles,
            ct.as_bytes(),
            Limits {
                php_max_file_uploads: Limits::ALL_FILES,
                ..Limits::default()
            },
            Policy::default(),
        )
        .with_ranges(32768);
        s.feed(body);
        let f = s.finish();
        let parts: Vec<Part> = f
            .ranges
            .iter()
            .map(|r| Part {
                file: r.file,
                name: &r.name,
                filename: &r.filename,
                ct: &r.ct,
                class: r.class.name(),
                start: r.start as usize,
                end: r.end as usize,
            })
            .collect();
        let headers: Vec<(&[u8], &[u8])> = cts
            .iter()
            .map(|c| (&b"Content-Type"[..], c.as_bytes()))
            .collect();
        let (hits, nr) = set.eval(&Request {
            method: b"POST",
            headers: &headers,
            raw: &body[..body.len().min(32768)],
            body_len: body.len() as u64,
            body: match f.enc {
                Encoding::Multipart if f.glued => Body::SomeParts(&parts),
                Encoding::Multipart => Body::Parts(&parts),
                Encoding::Urlencoded => Body::Form,
                Encoding::Raw => Body::Other,
            },
            body_status: BodyStatus::Ok,
            whole: None,
        });
        assert!(
            nr.is_empty() || f.glued && hits.is_empty(),
            "{name} {nr:?} {:?}",
            String::from_utf8_lossy(body)
        );
        match (hits.first(), nr.is_empty()) {
            (Some(h), _) => h.tag.clone(),
            (None, true) => "nil".into(),
            (None, false) => "nr".into(),
        }
    }
}

/// A request for the Lua: its Content-Type lines and its body.
pub fn told(cts: &[&str], body: &[u8]) -> Vec<u8> {
    let head: String = cts.iter().map(|c| format!("{c}\n")).collect();
    [head.as_bytes(), b"\0", body].concat()
}

/// What [`told`] was made of.
pub fn untold(value: &[u8]) -> (Vec<&str>, &[u8]) {
    let at = value.iter().position(|&b| b == 0).unwrap();
    let head = std::str::from_utf8(&value[..at]).unwrap();
    (head.split_terminator('\n').collect(), &value[at + 1..])
}
