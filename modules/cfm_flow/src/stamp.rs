//! What CFM's daemon is told of the client's connection with a solved challenge (`X-CFM-TLS` on `/__cfm_verify`; NATIVE-FLOW.md, step 6):
//! the `tls_fp` tuple, and behind it what else the connection says of its client. CFM's `cfm_tlsfp.lua` (`stamp`) made it before; its
//! `internal/tlsfp` reads the fields by their place, so they are the same byte for byte, and one that is not known is left empty where
//! a later one is there.
//!
//! | Field | From |
//! |---|---|
//! | 1 to 7 | `$cfm_tls_tuple` |
//! | 8, 9 | `$cfm_ja4`, `$cfm_ja4n`: both or none |
//! | 10 | `$cfm_h2fp`, in letters that the tuple may have |
//! | 11 | `$cfm_tls_rtt` |
//! | 12 | `$cfm_syn` |

use crate::question::{TUPLE_MAX, rtt, syn};

#[derive(Clone, Copy, Default)]
pub struct Connection<'a> {
    pub tuple: &'a [u8],
    pub ja4: &'a [u8],
    pub ja4n: &'a [u8],
    pub h2fp: &'a [u8],
    pub rtt: &'a [u8],
    pub syn: &'a [u8],
}

/// `SETTINGS|WINDOW|PRIORITY|PSEUDO|HEADERS` (patch 0002) without what separates or ends a field of the tuple:
/// `1:65536;2:0|15663105|0|m,a,s,p|1:0:256` is `1:65536,2:0/15663105/0/masp/1:0:256`. Empty: not of that shape.
fn h2(raw: &[u8]) -> Vec<u8> {
    let f: Vec<&[u8]> = raw.split(|&c| c == b'|').collect();
    if raw.len() > 1024 || f.len() != 5 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw.len());
    for (i, part) in f.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend(part.iter().filter_map(|&c| match c {
            b';' if i == 0 => Some(b','),
            b',' if i == 3 => None,
            b'~' => Some(b'_'),
            b'?' => Some(b'x'),
            c => Some(c),
        }));
    }
    if out.iter().all(|&c| c.is_ascii_alphanumeric() || b":,_/".contains(&c)) { out } else { Vec::new() }
}

/// None: nothing to tell (no TLS, or nobody made a tuple of it). It is never cut: a field that has no room is left out whole.
pub fn stamp(c: &Connection) -> Option<Vec<u8>> {
    if c.tuple.is_empty() || c.tuple.len() > TUPLE_MAX {
        return None;
    }
    let mut out = c.tuple.to_vec();
    let mut fields = 7;
    // behind the ones before it, which are empty where they are not known
    let mut add = |place: usize, values: &[&[u8]]| {
        let more = place - 1 - fields + values.iter().map(|v| v.len() + 1).sum::<usize>();
        let fits = out.len() + more <= TUPLE_MAX;
        if fits {
            out.resize(out.len() + place - 1 - fields, b'|');
            for v in values {
                out.push(b'|');
                out.extend_from_slice(v);
            }
            fields = place - 1 + values.len();
        }
        fits
    };
    if !c.ja4.is_empty() && !c.ja4n.is_empty() {
        add(8, &[c.ja4, c.ja4n]);
    }
    let h2 = h2(c.h2fp);
    if !h2.is_empty() {
        add(10, &[&h2]);
    }
    let rtt: &[u8] = if rtt(c.rtt) { c.rtt } else { b"" };
    // the two together; where there is no room for both, the first alone
    if !(syn(c.syn) && add(11, &[rtt, c.syn])) && !rtt.is_empty() {
        add(11, &[rtt]);
    }
    // it goes into a header
    (!out.iter().any(u8::is_ascii_control)).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUPLE: &[u8] = b"1|TLSv1.3|A:B|X25519|h2|HTTP/2.0|.";
    const ALL: Connection = Connection {
        tuple: TUPLE,
        ja4: b"t13d",
        ja4n: b"t13n",
        h2fp: b"1:65536;2:0;4:6291456|15663105|0|m,a,s,p|1:0:256",
        rtt: b"10/2/9/3",
        syn: b"mstnw/64240/1460/8/52/d",
    };

    fn t(c: Connection) -> String {
        String::from_utf8(stamp(&c).unwrap()).unwrap()
    }

    #[test]
    fn each_field_has_its_place() {
        let id = "1|TLSv1.3|A:B|X25519|h2|HTTP/2.0|.";
        assert_eq!(t(ALL), format!("{id}|t13d|t13n|1:65536,2:0,4:6291456/15663105/0/masp/1:0:256|10/2/9/3|mstnw/64240/1460/8/52/d"));
        assert_eq!(t(Connection { tuple: TUPLE, ..Default::default() }), id);
        assert_eq!(t(Connection { tuple: TUPLE, syn: ALL.syn, ..Default::default() }), format!("{id}|||||mstnw/64240/1460/8/52/d"));
        assert_eq!(t(Connection { tuple: TUPLE, rtt: ALL.rtt, ..Default::default() }), format!("{id}||||10/2/9/3"));
        assert_eq!(t(Connection { ja4n: b"", ..ALL }), format!("{id}|||1:65536,2:0,4:6291456/15663105/0/masp/1:0:256|10/2/9/3|mstnw/64240/1460/8/52/d"));
        assert_eq!(t(Connection { h2fp: b"1:2|3|4", ..ALL }), format!("{id}|t13d|t13n||10/2/9/3|mstnw/64240/1460/8/52/d"));
    }

    #[test]
    fn nothing_to_tell() {
        assert_eq!(stamp(&Connection { tuple: b"", ..ALL }), None);
        assert_eq!(stamp(&Connection { tuple: &[b'x'; TUPLE_MAX + 1], ..ALL }), None);
        assert_eq!(stamp(&Connection { tuple: b"1|TLSv1.3\r\nX: y|||||", ..ALL }), None);
    }

    #[test]
    fn what_has_no_room_is_left_out_whole() {
        for short in 0..120 {
            let tuple = vec![b'x'; TUPLE_MAX - short];
            let v = stamp(&Connection { tuple: &tuple, ..ALL }).unwrap();
            assert!(v.len() <= TUPLE_MAX && v.starts_with(&tuple));
        }
    }
}
