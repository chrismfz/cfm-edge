//! An answer of the daemon's HTTP server (Go's net/http) as it comes over the socket.

/// The most of an answer that is taken: a decision has some hundred bytes.
pub const MOST: usize = 64 * 1024;
const HEAD_MOST: usize = 8 * 1024;

#[derive(Debug, PartialEq)]
pub struct Reply {
    pub code: u16,
    pub body: Vec<u8>,
    /// the connection can be asked again
    pub keep: bool,
}

/// It is not an answer, or too much of one.
#[derive(Debug, PartialEq)]
pub struct Bad;

fn line(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = b.iter().position(|&c| c == b'\n')?;
    Some((b[..i].strip_suffix(b"\r").unwrap_or(&b[..i]), &b[i + 1..]))
}

fn number(s: &[u8], radix: u32) -> Option<usize> {
    let s = core::str::from_utf8(s).ok().filter(|s| (1..=8).contains(&s.len()) && s.bytes().all(|c| (c as char).is_digit(radix)))?;
    usize::from_str_radix(s, radix).ok()
}

/// What has come so far. None: more has to come. `ended`: nothing more will.
pub fn read(b: &[u8], ended: bool) -> Result<Option<Reply>, Bad> {
    let more = |have: usize, most: usize| if ended || have > most { Err(Bad) } else { Ok(None) };
    let Some((status, mut rest)) = line(b) else { return more(b.len(), HEAD_MOST) };
    let code = match status {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', v @ (b'0' | b'1'), b' ', code @ ..] if code.len() == 3 || code.get(3) == Some(&b' ') => {
            (number(&code[..3], 10).ok_or(Bad)? as u16, *v == b'1')
        }
        _ => return Err(Bad),
    };
    let (code, mut keep) = code;
    let (mut length, mut chunked) = (None, false);
    loop {
        let Some((h, after)) = line(rest) else { return more(b.len(), HEAD_MOST) };
        rest = after;
        if h.is_empty() {
            break;
        }
        let i = h.iter().position(|&c| c == b':').ok_or(Bad)?;
        let (name, value) = (h[..i].to_ascii_lowercase(), h[i + 1..].trim_ascii().to_ascii_lowercase());
        match &name[..] {
            b"content-length" => {
                let n = number(&value, 10).filter(|n| *n <= MOST).ok_or(Bad)?;
                if length.replace(n).is_some_and(|had| had != n) {
                    return Err(Bad);
                }
            }
            b"transfer-encoding" if value == b"chunked" => chunked = true,
            b"transfer-encoding" => return Err(Bad),
            b"connection" => keep &= value != b"close",
            _ => (),
        }
    }
    if code < 200 {
        return Err(Bad); // nobody asked for one of these
    }
    let none = matches!(code, 204 | 304);
    if none || !chunked && length.is_some() {
        let n = if none { 0 } else { length.unwrap_or(0) };
        return match rest.get(..n) {
            Some(body) => Ok(Some(Reply { code, body: body.to_vec(), keep: keep && rest.len() == n })),
            None => more(rest.len(), MOST),
        };
    }
    if !chunked {
        // up to the end
        return if ended && rest.len() <= MOST { Ok(Some(Reply { code, body: rest.to_vec(), keep: false })) } else { more(rest.len(), MOST) };
    }
    let mut body = Vec::new();
    loop {
        let Some((size, after)) = line(rest) else { return more(b.len(), 2 * MOST) };
        let size = size.split(|&c| c == b';').next().unwrap_or_default().trim_ascii();
        let n = number(size, 16).ok_or(Bad)?;
        rest = after;
        if n == 0 {
            // what may follow it, up to an empty line
            loop {
                let Some((h, after)) = line(rest) else { return more(b.len(), 2 * MOST) };
                rest = after;
                if h.is_empty() {
                    return Ok(Some(Reply { code, body, keep: keep && rest.is_empty() }));
                }
            }
        }
        if body.len() + n > MOST {
            return Err(Bad);
        }
        let Some(part) = rest.get(..n) else { return more(b.len(), 2 * MOST) };
        body.extend(part);
        match line(&rest[n..]) {
            Some((b"", after)) => rest = after,
            Some(_) => return Err(Bad),
            None if rest.len() > n + 1 => return Err(Bad),
            None => return more(b.len(), 2 * MOST),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(s: &str) -> Result<Option<Reply>, Bad> {
        // cut anywhere it asks for more, and never says something else first
        for i in 0..s.len() {
            match read(&s.as_bytes()[..i], false) {
                Ok(None) => (),
                got => {
                    assert_eq!(got.is_err(), read(s.as_bytes(), false).is_err(), "at {i} of {s:?}: {got:?}");
                    break;
                }
            }
        }
        read(s.as_bytes(), false)
    }

    fn is(code: u16, body: &str, keep: bool) -> Result<Option<Reply>, Bad> {
        Ok(Some(Reply { code, body: body.into(), keep }))
    }

    #[test]
    fn answers() {
        assert_eq!(all("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"), is(200, "{}", true));
        assert_eq!(all("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nConnection: close\r\n\r\n{}"), is(200, "{}", false));
        assert_eq!(all("HTTP/1.0 200 OK\r\ncontent-length: 2\r\n\r\n{}"), is(200, "{}", false));
        assert_eq!(all("HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n"), is(200, "", true));
        assert_eq!(all("HTTP/1.1 204 No Content\r\n\r\n"), is(204, "", true));
        assert_eq!(all("HTTP/1.1 403 Forbidden\r\nContent-Length: 1\r\n\r\nx"), is(403, "x", true));
        assert_eq!(all("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nA;x=1\r\n0123456789\r\n0\r\nX: y\r\n\r\n"), is(200, "abc0123456789", true));
        // more than was asked for: its last word on this connection
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy", false), is(200, "x", false));
    }

    #[test]
    fn up_to_the_end() {
        let s = b"HTTP/1.1 200 OK\r\n\r\nabc";
        assert_eq!(read(s, false), Ok(None));
        assert_eq!(read(s, true), is(200, "abc", false));
        for cut in ["", "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"] {
            assert_eq!(read(cut.as_bytes(), true), Err(Bad), "{cut:?}");
        }
    }

    #[test]
    fn no_answers() {
        for s in [
            "SSH-2.0-x\r\n", "HTTP/2 200\r\n\r\n", "HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffff\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n",
        ] {
            assert_eq!(read(s.as_bytes(), false), Err(Bad), "{s:?}");
        }
        assert_eq!(read(&[b'a'; HEAD_MOST + 1], false), Err(Bad));
    }
}
