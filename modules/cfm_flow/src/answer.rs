//! May an answer be kept? Only one that lets the request through and asks for nothing more: `ip_action` and `vhost_action` are
//! "allow", and there is no `rule_action`. For that the JSON is read whole, and what is no JSON object is no answer.
//!
//! [`read`] has the whole decision, as CFM's `cfm.lua` and `cfm_rules.lua` read it.

use std::collections::BTreeMap;

use crate::middle::{Act, Decision};

const DEEP: usize = 16;

struct Json<'a> {
    b: &'a [u8],
    at: usize,
}

/// A value, as far as it matters here.
#[derive(Debug, PartialEq)]
enum Value {
    Text(Vec<u8>),
    Number(f64),
    Yes,
    No,
    List(Vec<Value>),
    Other,
}

impl Json<'_> {
    fn space(&mut self) {
        while matches!(self.b.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn take(&mut self, c: u8) -> Option<()> {
        self.space();
        (self.b.get(self.at) == Some(&c)).then(|| self.at += 1)
    }

    fn word(&mut self, w: &[u8]) -> Option<()> {
        self.b[self.at..].starts_with(w).then(|| self.at += w.len())
    }

    /// (an escape stays as it is, but for the simple ones: no name or word that matters has another)
    fn text(&mut self) -> Option<Vec<u8>> {
        self.take(b'"')?;
        let mut o = Vec::new();
        loop {
            let c = *self.b.get(self.at)?;
            self.at += 1;
            match c {
                b'"' => return Some(o),
                0..=31 => return None,
                b'\\' => {
                    let e = *self.b.get(self.at)?;
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => o.push(e),
                        b'b' | b'f' | b'n' | b'r' | b't' => o.extend([b'\\', e]),
                        b'u' => {
                            let h = self.b.get(self.at..self.at + 4).filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
                            self.at += 4;
                            let n = u32::from_str_radix(core::str::from_utf8(h).ok()?, 16).ok()?;
                            match u8::try_from(n) {
                                Ok(n) if n.is_ascii() => o.push(n),
                                _ => {
                                    o.extend(b"\\u");
                                    o.extend(h);
                                }
                            }
                        }
                        _ => return None,
                    }
                }
                _ => o.push(c),
            }
        }
    }

    fn number(&mut self) -> Option<f64> {
        let from = self.at;
        while matches!(self.b.get(self.at), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
            self.at += 1;
        }
        core::str::from_utf8(&self.b[from..self.at]).ok()?.parse::<f64>().ok()
    }

    fn value(&mut self, deep: usize) -> Option<Value> {
        self.space();
        match *self.b.get(self.at)? {
            b'"' => return self.text().map(Value::Text),
            b'{' => self.object(deep, |_, _| ())?,
            b'[' => {
                if deep == 0 {
                    return None;
                }
                self.at += 1;
                let mut all = Vec::new();
                if self.take(b']').is_none() {
                    loop {
                        all.push(self.value(deep - 1)?);
                        if self.take(b',').is_none() {
                            break;
                        }
                    }
                    self.take(b']')?;
                }
                return Some(Value::List(all));
            }
            b't' => {
                self.word(b"true")?;
                return Some(Value::Yes);
            }
            // a null is something in the Lua's eyes, and so it is here
            b'n' => self.word(b"null")?,
            b'f' => {
                self.word(b"false")?;
                return Some(Value::No);
            }
            _ => return self.number().map(Value::Number),
        }
        Some(Value::Other)
    }

    fn object(&mut self, deep: usize, mut member: impl FnMut(&[u8], Value)) -> Option<()> {
        if deep == 0 {
            return None;
        }
        self.take(b'{')?;
        if self.take(b'}').is_some() {
            return Some(());
        }
        loop {
            let name = self.text()?;
            self.take(b':')?;
            let v = self.value(deep - 1)?;
            member(&name, v);
            if self.take(b',').is_none() {
                return self.take(b'}');
            }
        }
    }
}

/// The daemon's own words for the address, the site and the rule, for the log: what [`Act`] leaves out is here. An `ip_action` or `vhost_action` that it does not
/// name is `allow`; a rule's, none. None: it is no JSON object.
pub fn words(body: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)> {
    let mut j = Json { b: body, at: 0 };
    let (mut ip, mut vhost, mut rule) = (None, None, None);
    j.object(DEEP, |name, v| {
        let to = match name {
            b"ip_action" => &mut ip,
            b"vhost_action" => &mut vhost,
            b"rule_action" => &mut rule,
            _ => return,
        };
        *to = match v {
            Value::Text(t) => Some(t),
            Value::No => None,
            _ => Some(b"?".to_vec()),
        };
    })?;
    j.space();
    let or = |v: Option<Vec<u8>>| v.unwrap_or_else(|| b"allow".to_vec());
    (j.at == body.len()).then(|| (or(ip), or(vhost), rule))
}

/// What the daemon says of an upload whose visitor waits: what was found, where it is to be refused (`block` is true). None: it passes.
pub(crate) fn blocked(body: &[u8]) -> Option<Vec<u8>> {
    let (mut j, mut block, mut what) = (Json { b: body, at: 0 }, false, Vec::new());
    j.object(DEEP, |name, v| match (name, v) {
        (b"block", v) => block = v == Value::Yes,
        (b"signature", Value::Text(t)) => what = t,
        _ => (),
    })?;
    j.space();
    (block && j.at == body.len()).then_some(what)
}

/// None: it is no JSON object. Of a name that is there twice the last counts.
pub fn may_keep(body: &[u8]) -> Option<bool> {
    let mut j = Json { b: body, at: 0 };
    let (mut ip, mut vhost, mut rule) = (false, false, false);
    j.object(DEEP, |name, v| match name {
        b"ip_action" => ip = v == Value::Text(b"allow".to_vec()),
        b"vhost_action" => vhost = v == Value::Text(b"allow".to_vec()),
        b"rule_action" => rule = v != Value::No,
        _ => (),
    })?;
    j.space();
    (j.at == body.len()).then_some(ip && vhost && !rule)
}

/// The names of the members that two JSON objects differ in, in whatever order they have them. For the log: none of what they say. None: one is no object.
pub fn fields_differ(a: &[u8], b: &[u8]) -> Option<Vec<String>> {
    let all = |body: &[u8]| {
        let (mut j, mut l) = (Json { b: body, at: 0 }, BTreeMap::new());
        j.object(DEEP, |name, v| _ = l.insert(name.to_vec(), v))?;
        j.space();
        (j.at == body.len()).then_some(l)
    };
    let (a, b) = (all(a)?, all(b)?);
    let mut names: Vec<&Vec<u8>> = a.keys().chain(b.keys()).filter(|n| a.get(*n) != b.get(*n)).collect();
    names.sort_unstable();
    names.dedup();
    let show = |n: &Vec<u8>| n.iter().map(|&c| char::from(c)).filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(20).collect();
    Some(names.into_iter().map(show).collect())
}

/// A rule's throttle: what is counted, and how many may pass in [`WINDOW`] seconds.
#[derive(Clone, Debug, PartialEq)]
pub enum Throttle {
    /// all visitors together: the rule's own count
    All { what: Vec<u8>, limit: u32 },
    /// each client
    Each { what: Vec<u8>, limit: u32 },
}

pub const WINDOW: u32 = 10;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Whole {
    pub decision: Decision,
    pub throttle: Option<Throttle>,
    /// for the log; empty: none
    pub rule: Vec<u8>,
}

/// The daemon's answer. `kept`: it was not asked just now. None: it is no JSON object.
pub fn read(body: &[u8], host: &[u8], kept: bool) -> Option<Whole> {
    let mut j = Json { b: body, at: 0 };
    let (mut o, mut rate, mut per, mut profile, mut clear) = (Whole::default(), None, Value::Other, Value::Other, false);
    let act = |v: &Value| match v {
        Value::Text(t) if t == b"block" => Act::Block,
        Value::Text(t) if t == b"challenge" => Act::Challenge,
        Value::Text(t) if t == b"throttle" => Act::Throttle,
        _ => Act::Allow,
    };
    // (a rule alone throttles)
    let side = |v: &Value| if act(v) == Act::Throttle { Act::Allow } else { act(v) };
    j.object(DEEP, |name, v| match name {
        b"ip_action" => o.decision.ip = side(&v),
        b"vhost_action" => o.decision.vhost = side(&v),
        b"rule_action" => o.decision.rule = act(&v),
        b"policy_deny" => o.decision.policy = v == Value::Yes,
        b"clrrv" => clear = v == Value::Number(0.0),
        b"rule_id" => {
            o.rule = match v {
                Value::Text(t) => t,
                _ => Vec::new(),
            }
        }
        b"throttle_rate" => {
            rate = match v {
                Value::Number(n) => Some(n),
                Value::Text(t) => core::str::from_utf8(&t).ok().and_then(|t| t.trim().parse().ok()),
                _ => None,
            }
        }
        b"throttle_per" => per = v,
        b"throttle_profile" => profile = v,
        _ => (),
    })?;
    j.space();
    if j.at != body.len() {
        return None;
    }
    o.decision.not_revoked = clear && !kept;
    if o.decision.rule == Act::Throttle {
        let key = |parts: &[&[u8]]| parts.concat();
        let whom: Option<&[u8]> = match &per {
            Value::Text(t) if t == b"vhost" => Some(host),
            Value::Text(t) if t == b"node" => Some(b"*"),
            _ => None,
        };
        let rate = rate.filter(|n| *n > 0.0 && n.is_finite());
        o.throttle = Some(match (rate, whom) {
            (Some(n), Some(whom)) if !o.rule.is_empty() => {
                Throttle::All { what: key(&[b"trt|", &o.rule, b"|", whom]), limit: (n * f64::from(WINDOW) + 0.5).floor().max(1.0) as u32 }
            }
            _ => {
                let (name, limit): (&[u8], u32) = match &profile {
                    Value::Text(t) if t == b"medium_bot" => (b"medium_bot", 10),
                    Value::Text(t) if t == b"hard_bot" => (b"hard_bot", 5),
                    _ => (b"soft_bot", 20),
                };
                Throttle::Each { what: key(&[b"tr|", name, b"|", host]), limit }
            }
        });
    }
    Some(o)
}

#[cfg(test)]
mod tests {
    use super::{Act, Throttle, fields_differ, may_keep, read, words};

    #[test]
    fn what_differs() {
        let of = |a: &str, b: &str| fields_differ(a.as_bytes(), b.as_bytes()).map(|l| l.join(","));
        let some = |s: &str| Some(s.to_string());
        assert_eq!(of(r#"{"a":1,"b":"x\/y","c":[1,2]}"#, r#"{ "c":[1,2], "b":"x/y", "a":1.0 }"#), some(""));
        assert_eq!(of(r#"{"a":1,"b":"x","c":[1,2],"d_e":1}"#, r#"{"c":[2,1],"b":"X","a":"1","f":null}"#), some("a,b,c,d_e,f"));
        assert_eq!(of(r#"{"a":"\u0001é"}"#, r#"{"a":"\u0002é"}"#), some("a"));
        assert_eq!((of("{}", "{"), of("[]", "{}"), of("{}", "{}x")), (None, None, None));
    }

    #[test]
    fn the_whole_of_it() {
        let of = |s: &str, kept| read(s.as_bytes(), b"a.gr", kept).unwrap();
        let d = of(r#"{"clrrv":0,"ip_action":"block","vhost_action":"challenge","rule_action":"observe","policy_deny":true,"rule_id":"r_1"}"#, false);
        assert_eq!((d.decision.ip, d.decision.vhost, d.decision.rule), (Act::Block, Act::Challenge, Act::Allow));
        assert_eq!((d.decision.policy, d.decision.not_revoked, &d.rule[..], &d.throttle), (true, true, &b"r_1"[..], &None));
        let d = of(r#"{"clrrv":0,"ip_action":"throttle","policy_deny":1}"#, true);
        assert_eq!((d.decision.ip, d.decision.policy, d.decision.not_revoked), (Act::Allow, false, false));
        assert!(!of(r#"{"clrrv":1}"#, false).decision.not_revoked && !of("{}", false).decision.not_revoked);
        let all = |w: &str, limit| Some(Throttle::All { what: w.into(), limit });
        let each = |w: &str, limit| Some(Throttle::Each { what: w.into(), limit });
        for (more, want) in [
            (r#""throttle_rate":2,"throttle_per":"vhost","rule_id":"r""#, all("trt|r|a.gr", 20)),
            (r#""throttle_rate":0.25,"throttle_per":"node","rule_id":"r""#, all("trt|r|*", 3)),
            (r#""throttle_rate":"0.01","throttle_per":"node","rule_id":"r""#, all("trt|r|*", 1)),
            (r#""throttle_rate":2,"throttle_per":"vhost""#, each("tr|soft_bot|a.gr", 20)),
            (r#""throttle_rate":2,"throttle_per":"ip","rule_id":"r","throttle_profile":"hard_bot""#, each("tr|hard_bot|a.gr", 5)),
            (r#""throttle_rate":0,"throttle_per":"vhost","rule_id":"r","throttle_profile":"medium_bot""#, each("tr|medium_bot|a.gr", 10)),
            (r#""throttle_profile":"nobody's""#, each("tr|soft_bot|a.gr", 20)),
        ] {
            assert_eq!(of(&format!(r#"{{"rule_action":"throttle",{more}}}"#), false).throttle, want, "{more}");
        }
        for bad in ["", "[]", "{", r#"{"a":1}x"#] {
            assert_eq!(read(bad.as_bytes(), b"a.gr", false), None, "{bad}");
        }
    }

    #[test]
    fn its_own_words() {
        let of = |s: &str| words(s.as_bytes()).map(|(a, b, c)| [Some(a), Some(b), c].map(|t| t.map_or("-".into(), |t| String::from_utf8(t).unwrap())).join(" "));
        for (s, want) in [
            (r#"{"ip_action":"block","vhost_action":"shed","rule_action":"observe"}"#, Some("block shed observe")),
            (r#"{"x":1}"#, Some("allow allow -")),
            (r#"{"ip_action":false,"vhost_action":1,"rule_action":false}"#, Some("allow ? -")),
            (r#"{"ip_action":"#, None),
            ("[]", None),
        ] {
            assert_eq!(of(s).as_deref(), want, "{s}");
        }
    }

    #[test]
    fn what_may_be_kept() {
        for (s, want) in [
            (r#"{"clrrv":0,"ip_action":"allow","vhost_action":"allow"}"#, Some(true)),
            ("{\"clrrv\":0,\"ip_action\":\"allow\",\"vhost_action\":\"allow\"}\n", Some(true)),
            (r#" { "ip_action" : "allow" , "vhost_action" : "allow", "x":[1,-2.5e3,{"y":[]},true,null] } "#, Some(true)),
            (r#"{"ip_action":"allow","vhost_action":"allow","rule_action":false}"#, Some(true)),
            (r#"{"ip_action":"\u0061llow","vhost_action":"allow"}"#, Some(true)),
            (r#"{"ip_action":"allow","vhost_action":"allow","rule_action":"allow"}"#, Some(false)),
            (r#"{"ip_action":"allow","vhost_action":"allow","rule_action":null}"#, Some(false)),
            (r#"{"ip_action":"allow","vhost_action":"allow","rule_action":""}"#, Some(false)),
            (r#"{"ip_action":"allow","vhost_action":"allow","ip_action":"block"}"#, Some(false)),
            (r#"{"x":{"ip_action":"allow","vhost_action":"allow"}}"#, Some(false)),
            (r#"{"ip_action":"Allow","vhost_action":"allow"}"#, Some(false)),
            (r#"{"ip_action":"allow"}"#, Some(false)),
            (r#"{"ip_action":true,"vhost_action":"allow"}"#, Some(false)),
            ("{}", Some(false)),
            ("", None), ("[]", None), ("\"allow\"", None), ("{", None), (r#"{"a":1}x"#, None), (r#"{"a":1,}"#, None), (r#"{"a":tru}"#, None), (r#"{"a":-}"#, None),
            (r#"{"a":"\q"}"#, None), ("{\"a\":\"\n\"}", None), (r#"{"a":"\u00g0"}"#, None),
        ] {
            assert_eq!(may_keep(s.as_bytes()), want, "{s}");
        }
        let deep = |n: usize| format!("{{\"a\":{}{}}}", "[".repeat(n), "]".repeat(n));
        assert_eq!((may_keep(deep(15).as_bytes()), may_keep(deep(16).as_bytes()), may_keep(deep(60_000).as_bytes())), (Some(false), None, None));
    }
}
