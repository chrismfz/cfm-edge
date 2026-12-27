//! The `tls_fp` tuple, as CFM's `cfm_tlsfp.lua` builds it (NATIVE-FP.md, F5):
//!
//! `1|protocol|ciphers|curves|ALPN|HTTP version|resumed`
//!
//! The daemon hashes the first five fields into the `tls_fp` id, which names
//! every fingerprint in cfm-web and every policy an operator arms: a byte of
//! difference is another client. So this keeps the Lua's rules to the letter
//! (`tests/tls.rs` runs both): the characters it lets through, the bound of a
//! field and of the whole, where a list is cut and the `TRUNC` it then ends in.
//!
//! All but the HTTP version is the connection's: [`Tls::new`] once,
//! [`Tls::tuple`] for each request.

/// The most a field holds.
pub const MAX_FIELD: usize = 1024;
/// The most the tuple holds; CFM's `internal/tlsfp` refuses a longer one.
pub const MAX_TUPLE: usize = 2048;

const VERSION: &[u8] = b"1";
const TRUNC: &[u8] = b":TRUNC";

/// What a connection's handshake gives the tuple, clean and bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tls {
    protocol: Box<[u8]>,
    ciphers: Box<[u8]>,
    curves: Box<[u8]>,
    alpn: Box<[u8]>,
    reused: Box<[u8]>,
}

/// `v` within `limit` bytes: whole entries of the `:` list, then `TRUNC`.
/// Nothing where not even that fits.
fn cut(v: &[u8], limit: usize) -> (&[u8], &[u8]) {
    if v.len() <= limit {
        return (v, b"");
    }
    let room = limit.saturating_sub(TRUNC.len());
    if room == 0 {
        return (b"", b"");
    }
    let head = v.get(..room).unwrap_or(v);
    let end = head.iter().rposition(|&b| b == b':').unwrap_or(head.len());
    (head.get(..end).unwrap_or(head), TRUNC)
}

/// Only the characters nginx renders these values in, so no `|` and no line
/// end; at most [`MAX_FIELD`].
fn clean(v: &[u8]) -> Box<[u8]> {
    if v == b"-" {
        return Box::default();
    }
    let kept: Vec<u8> = v
        .iter()
        .copied()
        .filter(|b| b.is_ascii_alphanumeric() || b".-_:/,+".contains(b))
        // one more than fits is enough to know that it does not
        .take(MAX_FIELD + 1)
        .collect();
    match cut(&kept, MAX_FIELD) {
        (_, b"") => kept.into(),
        (head, mark) => [head, mark].concat().into(),
    }
}

impl Tls {
    /// From nginx's `$ssl_protocol`, `$ssl_ciphers`, `$ssl_curves`,
    /// `$ssl_alpn_protocol` and `$ssl_session_reused`, empty where not set.
    /// `None` without a protocol: no handshake to describe.
    pub fn new(protocol: &[u8], ciphers: &[u8], curves: &[u8], alpn: &[u8], reused: &[u8]) -> Option<Tls> {
        let protocol = clean(protocol);
        if protocol.is_empty() {
            return None;
        }
        Some(Tls {
            protocol,
            ciphers: clean(ciphers),
            curves: clean(curves),
            alpn: clean(alpn),
            reused: clean(reused),
        })
    }

    /// The tuple of a request with `$server_protocol` `http`. A client chooses
    /// the length of both lists, so they give way when the whole is too long,
    /// never a field after them. `None` where even that is not enough.
    pub fn tuple(&self, http: &[u8]) -> Option<Vec<u8>> {
        let http = clean(http);
        let rest = [VERSION, &self.protocol, &self.alpn, &http, &self.reused];
        let budget = MAX_TUPLE.saturating_sub(rest.iter().map(|f| f.len()).sum::<usize>() + 6);
        let (mut ciphers, mut curves) = ((&self.ciphers[..], &b""[..]), (&self.curves[..], &b""[..]));
        let (a, b) = (self.ciphers.len(), self.curves.len());
        if a + b > budget {
            let half = budget / 2;
            if a > half && b > half {
                ciphers = cut(&self.ciphers, half);
                curves = cut(&self.curves, budget - half);
            } else if a > half {
                ciphers = cut(&self.ciphers, budget.saturating_sub(b));
            } else {
                curves = cut(&self.curves, budget.saturating_sub(a));
            }
        }
        let parts: [&[u8]; 15] = [
            VERSION, b"|", &self.protocol, b"|", ciphers.0, ciphers.1, b"|", curves.0, curves.1, b"|",
            &self.alpn, b"|", &http, b"|", &self.reused,
        ];
        let len: usize = parts.iter().map(|p| p.len()).sum();
        (len <= MAX_TUPLE).then(|| parts.concat())
    }
}
