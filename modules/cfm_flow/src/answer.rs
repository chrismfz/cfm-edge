//! May an answer be kept? Only one that lets the request through and asks for nothing more: `ip_action` and `vhost_action` are
//! "allow", and there is no `rule_action`. For that the JSON is read whole, and what is no JSON object is no answer.
//!
//! [`read`] has the whole decision, as CFM's `cfm.lua` and `cfm_rules.lua` read it.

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
                if self.take(b']').is_none() {
                    loop {
                        self.value(deep - 1)?;
                        if self.take(b',').is_none() {
                            break;
                        }
                    }
                    self.take(b']')?;
                }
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
    use super::{Act, Throttle, may_keep, read};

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
