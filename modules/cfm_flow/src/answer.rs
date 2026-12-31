//! May an answer be kept? Only one that lets the request through and asks for nothing more: `ip_action` and `vhost_action` are
//! "allow", and there is no `rule_action`. For that the JSON is read whole, and what is no JSON object is no answer.

const DEEP: usize = 16;

struct Json<'a> {
    b: &'a [u8],
    at: usize,
}

/// A value, as far as it matters here.
#[derive(Debug, PartialEq)]
enum Value {
    Text(Vec<u8>),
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

    fn number(&mut self) -> Option<()> {
        let from = self.at;
        while matches!(self.b.get(self.at), Some(b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')) {
            self.at += 1;
        }
        core::str::from_utf8(&self.b[from..self.at]).ok()?.parse::<f64>().ok().map(|_| ())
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
            b't' => self.word(b"true")?,
            // a null is something in the Lua's eyes, and so it is here
            b'n' => self.word(b"null")?,
            b'f' => {
                self.word(b"false")?;
                return Some(Value::No);
            }
            _ => self.number()?,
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

#[cfg(test)]
mod tests {
    use super::may_keep;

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
