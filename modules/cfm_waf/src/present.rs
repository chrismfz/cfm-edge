//! Which of the rules' strings stand in a request's body, looked up once.
//!
//! Most rules look for a few strings, and most bodies hold none of them. So the
//! strings of every rule are searched together, in one pass over the bytes the
//! rules read, and a condition that needs one that is not there is answered `no`
//! without a look at its value: the cost of a clean body does not grow with the
//! rules.
//!
//! It only ever says that a string is **not** in the body. The pass reads the
//! body as it was sent, whatever the case of its letters, so what it does not
//! find is in no value cut from those bytes, lowercased or not. Everything else
//! (the string is there, the bytes were not all read, a value a transform made)
//! runs the condition as if this did not exist: it changes what an answer costs,
//! never the answer (`tests/rules.rs`, `fuzz_targets/parts.rs`). A request that
//! would run out of its budget without it may get more rules answered with it,
//! never fewer: the pass is not paid for out of the budget.

use aho_corasick::AhoCorasick;

/// The most bytes of strings that are looked for together: many times what CFM's
/// rules have. A file past it loads and runs without the pass, which would
/// otherwise take seconds and tens of MB to load.
pub(crate) const MAX_BYTES: usize = 256 << 10;

/// The strings of a rules file's conditions, each once, lowercased.
pub(crate) struct Strings {
    pub(crate) ac: AhoCorasick,
    pub(crate) n: usize,
    /// What each condition that needs some needs in its value: of each list,
    /// one of these at least.
    pub(crate) needs: Vec<Vec<Vec<u32>>>,
}

impl Strings {
    /// Which of `needs` no value cut from `body` can meet. None: too many
    /// matches to be worth it (a body made of them), so nothing is known.
    pub(crate) fn unmet(&self, body: &[u8]) -> Option<Vec<bool>> {
        let mut seen = vec![false; self.n];
        let mut left = self.n;
        let mut matches = 64 + body.len() / 8;
        for m in self.ac.find_overlapping_iter(body) {
            matches = matches.checked_sub(1)?;
            let s = &mut seen[m.pattern().as_usize()];
            if !*s {
                *s = true;
                left -= 1;
                if left == 0 {
                    break;
                }
            }
        }
        let unmet = |c: &Vec<Vec<u32>>| c.iter().any(|l| !l.iter().any(|&i| seen[i as usize]));
        Some(self.needs.iter().map(unmet).collect())
    }
}

/// What the pass costs, which no answer shows.
#[cfg(test)]
mod tests {
    use super::MAX_BYTES;
    use crate::{Body, BodyStatus, Part, Request, RuleSet};

    fn load(rules: &[String]) -> RuleSet {
        let f = r#"{"version": 1, "engine_min": 1, "window": 32768, "rules": ["#;
        let s = RuleSet::load(format!("{f}{}]}}", rules.join(",")).as_bytes());
        assert!(
            s.error.is_none() && s.not_loaded.is_empty(),
            "{}",
            s.summary()
        );
        s
    }

    /// A rule on `target` that looks for `v`.
    fn rule(id: u32, target: &str, v: &str, more: &str) -> String {
        format!(
            r#"{{"id": {id}, "tag": "T", "where": [{{{target}}}], "match": [{{"op": "pm", "v": [{v}]}}]{more}}}"#
        )
    }

    const HEAD: &str = r#""t": "raw_head""#;
    const FILE: &str = r#""t": "file""#;
    const PHOTO: &str = r#""t": "file", "class": ["jpeg"]"#;
    const FIELD: &str = r#""t": "field""#;

    /// How far `set` looks for its strings, on 32 KB of `body`.
    fn look(set: &RuleSet, body: Body) -> usize {
        let raw = [b'x'; 32768];
        let req = Request {
            method: b"POST",
            headers: &[],
            raw: &raw,
            body_len: 32768,
            body,
            body_status: BodyStatus::Ok,
            whole: None,
        };
        set.look(&req, &set.applies(req.method, req.headers))
    }

    fn part(file: bool, class: &str, start: usize, end: usize) -> Part<'_> {
        Part {
            file,
            name: b"f",
            filename: b"",
            ct: b"",
            class,
            start,
            end,
        }
    }

    #[test]
    fn no_further_than_the_rules_read() {
        let two = |a: &str, b: &str| load(&[rule(1, a, r#""yy""#, ""), rule(2, b, r#""zz""#, "")]);
        // the two of them read the body's head; one alone needs no help
        assert_eq!(look(&two(HEAD, HEAD), Body::Other), 256);
        assert_eq!(look(&load(&[rule(1, HEAD, r#""yy""#, "")]), Body::Other), 0);
        // no file in the body, or not of its class: the head's rule is alone
        let set = two(HEAD, FILE);
        assert_eq!(look(&set, Body::Other), 0);
        assert_eq!(look(&set, Body::Unread), 0);
        assert_eq!(look(&set, Body::Form), 0);
        assert_eq!(look(&set, Body::Parts(&[part(false, "", 100, 9000)])), 0);
        let gif = [part(true, "gif", 100, 9000)];
        assert_eq!(look(&two(HEAD, PHOTO), Body::Parts(&gif)), 0);
        // as far as the files go, when that is less than the rules read
        let far = [part(true, "jpeg", 100, 200), part(true, "jpeg", 300, 9000)];
        assert_eq!(look(&two(FILE, PHOTO), Body::Parts(&far)), 9000);
        assert_eq!(look(&two(FILE, PHOTO), Body::SomeParts(&far)), 9000);
        let small = [part(true, "jpeg", 30000, 30100)];
        assert_eq!(look(&two(FILE, PHOTO), Body::Parts(&small)), 0);
        let past = [part(true, "jpeg", 100, 99999)];
        assert_eq!(look(&two(FILE, PHOTO), Body::Parts(&past)), 32768);
        // the first bytes of each file, `head`, are little
        let head = |id| rule(id, FILE, r#""yy""#, r#", "head": 9"#);
        assert_eq!(look(&load(&[head(1), head(2)]), Body::Parts(&far)), 0);
        assert_eq!(look(&two(FIELD, FIELD), Body::Form), 32768);
        // a rule that does not run
        let get = rule(
            3,
            r#""t": "raw""#,
            r#""zz""#,
            r#", "head": 32768, "when": {"method": ["GET"]}"#,
        );
        let set = load(&[
            rule(1, HEAD, r#""yy""#, ""),
            rule(2, HEAD, r#""zz""#, ""),
            get,
        ]);
        assert_eq!(look(&set, Body::Other), 256);
        // strings no look helps with: of one byte, in a header, negated
        let set = load(&[
            rule(1, HEAD, r#""yy", "z""#, ""),
            rule(2, r#""t": "header", "key": "x-a""#, r#""zz""#, ""),
        ]);
        assert!(set.strings.is_none());
        assert_eq!(look(&set, Body::Other), 0);
    }

    #[test]
    fn a_body_made_of_the_strings_is_given_up_on() {
        let v: Vec<String> = (2..=64).map(|n| format!("\"{}\"", "a".repeat(n))).collect();
        let set = load(&[
            rule(1, HEAD, &v.join(","), ""),
            rule(2, HEAD, r#""zz""#, ""),
        ]);
        let s = set.strings.unwrap();
        assert!(s.unmet(&[b'a'; 32768]).is_none());
        // a match every 16 bytes is no such body
        let some = b"..............aa".repeat(2048);
        assert_eq!(s.unmet(&some), Some(vec![false, true]));
        assert_eq!(s.unmet(b""), Some(vec![true, true]));
    }

    #[test]
    fn what_it_may_cost_to_load() {
        // `n` rules of 250 strings of 16 bytes
        let set = |n: usize| {
            let rules: Vec<String> = (0..n)
                .map(|i| {
                    let v: Vec<String> = (0..250).map(|j| format!("\"{i:06}-{j:09}\"")).collect();
                    rule(i as u32 + 1, HEAD, &v.join(","), "")
                })
                .collect();
            load(&rules)
        };
        let most = MAX_BYTES / (250 * 16);
        let s = set(most).strings.unwrap();
        assert!(s.ac.memory_usage() < 16 << 20, "{}", s.ac.memory_usage());
        let over = set(most + 1);
        assert!(over.strings.is_none());
        assert_eq!(look(&over, Body::Other), 0);
    }
}
