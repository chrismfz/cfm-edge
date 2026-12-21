//! A strict JSON reader for the rules file (`/etc/cfm-edge/cfm-waf.rules`).
//!
//! Strict on purpose: any syntax error, invalid UTF-8, a lone surrogate, a
//! control character in a string, a non-integer number, or a limit passed
//! rejects the whole document. A rejected file loads no rule, so every rule
//! stays with its Lua twin: stricter than CFM's Go writer is safe, looser would
//! not be. Nothing here panics: every byte is read with `get`, and every limit
//! is checked before it is passed.
//!
//! Numbers: only integers that fit an `i64` (the schema has no other kind).
//! Objects keep their keys in order, repeats included: the schema refuses a
//! repeated key itself, so that a repeat inside one rule costs that rule only.

use std::fmt;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_input: usize,
    pub max_string: usize,
    pub max_depth: usize,
    /// values in the whole document (every array element and object member)
    pub max_values: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input: 8 << 20,
            max_string: 64 << 10,
            max_depth: 16,
            max_values: 1 << 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Str(_) => "string",
            Value::Arr(_) => "array",
            Value::Obj(_) => "object",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    StringTooLong,
    TooDeep,
    TooManyValues,
    Syntax(usize, &'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => write!(f, "file too large"),
            Error::StringTooLong => write!(f, "a string too long"),
            Error::TooDeep => write!(f, "nested too deep"),
            Error::TooManyValues => write!(f, "too many values"),
            Error::Syntax(at, what) => write!(f, "{what} at byte {at}"),
        }
    }
}

pub fn parse(input: &[u8], lim: Limits) -> Result<Value, Error> {
    if input.len() > lim.max_input {
        return Err(Error::TooLarge);
    }
    let mut p = P {
        s: input,
        i: 0,
        lim,
        values: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(Error::Syntax(p.i, "trailing data"));
    }
    Ok(v)
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    lim: Limits,
    values: usize,
}

impl P<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &[u8], v: Value) -> Result<Value, Error> {
        match self.s.get(self.i..self.i + word.len()) {
            Some(w) if w == word => {
                self.i += word.len();
                Ok(v)
            }
            _ => Err(Error::Syntax(self.i, "bad literal")),
        }
    }

    fn count(&mut self) -> Result<(), Error> {
        self.values += 1;
        if self.values > self.lim.max_values {
            return Err(Error::TooManyValues);
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        self.count()?;
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.lit(b"true", Value::Bool(true)),
            Some(b'f') => self.lit(b"false", Value::Bool(false)),
            Some(b'n') => self.lit(b"null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(Error::Syntax(self.i, "unexpected byte")),
            None => Err(Error::Syntax(self.i, "unexpected end")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > self.lim.max_depth {
            return Err(Error::TooDeep);
        }
        self.i += 1;
        let mut m = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Obj(m));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(Error::Syntax(self.i, "expected a key"));
            }
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(Error::Syntax(self.i, "expected ':'"));
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth)?;
            m.push((k, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Obj(m));
                }
                _ => return Err(Error::Syntax(self.i, "expected ',' or '}'")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > self.lim.max_depth {
            return Err(Error::TooDeep);
        }
        self.i += 1;
        let mut a = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Arr(a));
        }
        loop {
            self.ws();
            a.push(self.value(depth)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                _ => return Err(Error::Syntax(self.i, "expected ',' or ']'")),
            }
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.i += 1;
                if let Some(b'0'..=b'9') = self.peek() {
                    return Err(Error::Syntax(self.i, "leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.i += 1;
                }
            }
            _ => return Err(Error::Syntax(self.i, "bad number")),
        }
        if let Some(b'.' | b'e' | b'E') = self.peek() {
            return Err(Error::Syntax(self.i, "not an integer"));
        }
        let txt = core::str::from_utf8(self.s.get(start..self.i).unwrap_or(&[]))
            .map_err(|_| Error::Syntax(start, "bad number"))?;
        txt.parse::<i64>()
            .map(Value::Int)
            .map_err(|_| Error::Syntax(start, "integer out of range"))
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = match self.peek() {
                Some(c @ b'0'..=b'9') => c - b'0',
                Some(c @ b'a'..=b'f') => c - b'a' + 10,
                Some(c @ b'A'..=b'F') => c - b'A' + 10,
                _ => return Err(Error::Syntax(self.i, "bad \\u escape")),
            };
            v = v * 16 + d as u32;
            self.i += 1;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.i += 1; // the opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            if out.len() > self.lim.max_string {
                return Err(Error::StringTooLong);
            }
            let Some(c) = self.peek() else {
                return Err(Error::Syntax(self.i, "unterminated string"));
            };
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\\' => {
                    self.i += 1;
                    let Some(e) = self.peek() else {
                        return Err(Error::Syntax(self.i, "unterminated escape"));
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let at = self.i;
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.s.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err(Error::Syntax(at, "lone surrogate"));
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Error::Syntax(at, "lone surrogate"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(Error::Syntax(at, "lone surrogate"));
                            } else {
                                hi
                            };
                            let ch =
                                char::from_u32(cp).ok_or(Error::Syntax(at, "bad code point"))?;
                            let mut b = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                        }
                        _ => return Err(Error::Syntax(self.i - 1, "bad escape")),
                    }
                }
                0..=0x1f => return Err(Error::Syntax(self.i, "control character in a string")),
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        if out.len() > self.lim.max_string {
            return Err(Error::StringTooLong);
        }
        String::from_utf8(out).map_err(|_| Error::Syntax(self.i, "invalid UTF-8"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Value, Error> {
        parse(s.as_bytes(), Limits::default())
    }

    #[test]
    fn values() {
        assert_eq!(
            p(r#" {"a":[1,-2,true,null,"x\u00e9\ud83d\ude00"],"a":{}} "#).unwrap(),
            Value::Obj(vec![
                (
                    "a".into(),
                    Value::Arr(vec![
                        Value::Int(1),
                        Value::Int(-2),
                        Value::Bool(true),
                        Value::Null,
                        Value::Str("xé😀".into())
                    ])
                ),
                ("a".into(), Value::Obj(vec![]))
            ])
        );
    }

    #[test]
    fn strict() {
        for bad in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "01",
            "1.5",
            "1e3",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "\"a\u{1}\"",
            "[1] x",
            "tru",
            "\"\\x\"",
            "99999999999999999999",
            "{1:2}",
        ] {
            assert!(p(bad).is_err(), "{bad:?} accepted");
        }
        assert!(parse(b"\"\xff\"", Limits::default()).is_err());
    }

    #[test]
    fn limits() {
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert_eq!(p(&deep), Err(Error::TooDeep));
        let lim = Limits {
            max_string: 3,
            ..Limits::default()
        };
        assert_eq!(parse(b"\"abcd\"", lim), Err(Error::StringTooLong));
        let lim = Limits {
            max_values: 3,
            ..Limits::default()
        };
        assert_eq!(parse(b"[1,2,3]", lim), Err(Error::TooManyValues));
        let lim = Limits {
            max_input: 2,
            ..Limits::default()
        };
        assert_eq!(parse(b"[1]", lim), Err(Error::TooLarge));
    }
}
