//! The texts most rules on a request's query read, each made once a request, and only when
//! a rule that may match reads it ([`crate::gate`]).
//!
//! They are CFM's (`cfm_waf_util.lua` `scan_str`, `cfm_waf.lua` `get_norm_args`): `%XX`
//! decoded twice, lowercase, so many bytes of the path and of the query each.

use std::cell::OnceCell;

use crate::request::Asked;
use crate::tf::lua_normalize;

/// How much of the path, and of the query, is read: CFM's `uri_scan_len` as it ships
/// (at another one the Lua does not ask).
pub const LINE_READ: usize = 8192;
/// And of the query, by the rules that read less: CFM's `max_scan_len`.
pub const ARGS_READ: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Text {
    /// the path, `?`, the query
    Query,
    /// the same, the path up to a `data:` URI in it
    QueryNoData,
    /// the same as the first, a `+` in the query a space where a `;` or a `|` stands
    /// in it (rule 320's)
    QueryPlus,
    /// the query, [`ARGS_READ`] of it
    Args,
    /// the query, [`LINE_READ`] of it
    ArgsWide,
}

pub(crate) const TEXTS: usize = Text::ALL.len();

/// What was made of one request.
#[derive(Default)]
pub(crate) struct Texts([OnceCell<Kept>; TEXTS]);

enum Kept {
    Own(Vec<u8>),
    /// it is another one
    Is(Text),
}

fn up_to(s: &[u8], n: usize) -> &[u8] {
    &s[..s.len().min(n)]
}

impl Text {
    /// By their numbers.
    pub(crate) const ALL: [Text; 5] = [Text::Query, Text::QueryNoData, Text::QueryPlus, Text::Args, Text::ArgsWide];

    /// A text that holds every string this one does, a space read as a `+` too.
    pub(crate) fn within(self, q: &Asked) -> Text {
        match self {
            // no `%XX` reaches over the `?` between the two
            Text::ArgsWide | Text::QueryPlus => Text::Query,
            Text::Args if q.query.is_none_or(|a| a.len() <= ARGS_READ) => Text::Query,
            Text::QueryNoData if data_uri_at(q.uri.unwrap_or(b"")).is_none() => Text::Query,
            t => t,
        }
    }

    /// What it is made of, one behind the other, if it is that but for the case of its
    /// letters. None: something in it may be encoded, or it is not made as simply.
    pub(crate) fn as_sent<'a>(self, q: &Asked<'a>) -> Option<[&'a [u8]; 3]> {
        let (path, query) = (q.uri.unwrap_or(b""), q.query.unwrap_or(b""));
        let of: [&[u8]; 3] = match self {
            Text::Query => [up_to(path, LINE_READ), b"?", up_to(query, LINE_READ)],
            Text::Args => [b"", b"", up_to(query, ARGS_READ)],
            _ => return None,
        };
        let plain = |s: &&[u8]| memchr::memchr(b'%', s).is_none();
        of.iter().all(plain).then_some(of)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Text::Query => "scan_query",
            Text::QueryNoData => "scan_query_nodata",
            Text::QueryPlus => "scan_query_plus",
            Text::Args => "scan_args",
            Text::ArgsWide => "scan_args_wide",
        }
    }

    pub(crate) fn lookup(name: &str) -> Option<Text> {
        Text::ALL.into_iter().find(|t| t.name() == name)
    }

    /// The most bytes making it reads.
    pub(crate) fn reads(self, q: &Asked) -> usize {
        let of = |s: Option<&[u8]>, n| s.map_or(0, |s| s.len().min(n));
        match self {
            Text::Args => of(q.query, ARGS_READ),
            Text::ArgsWide => of(q.query, LINE_READ),
            Text::QueryNoData => q.uri.map_or(0, <[u8]>::len) + of(q.query, LINE_READ),
            _ => of(q.uri, LINE_READ) + of(q.query, LINE_READ),
        }
    }

    fn make(self, q: &Asked, texts: &Texts) -> Kept {
        let (path, query) = (q.uri.unwrap_or(b""), q.query.unwrap_or(b""));
        let line = |path: &[u8], query: &[u8]| {
            let all = [up_to(path, LINE_READ), b"?", up_to(query, LINE_READ)].concat();
            Kept::Own(lua_normalize(&all))
        };
        match self {
            Text::Query => line(path, query),
            Text::QueryNoData => match data_uri_at(path) {
                Some(n) => line(&path[..n], query),
                None => Kept::Is(Text::Query),
            },
            Text::QueryPlus if !query.contains(&b'+') => Kept::Is(Text::Query),
            // what the rule on it looks for holds a space only next to one of these
            Text::QueryPlus if !texts.get(Text::Query, q).iter().any(|c| b";|".contains(c)) => {
                Kept::Is(Text::Query)
            }
            Text::QueryPlus => {
                let spaced = |c: &u8| if *c == b'+' { b' ' } else { *c };
                let query: Vec<u8> = up_to(query, LINE_READ).iter().map(spaced).collect();
                line(path, &query)
            }
            Text::Args => Kept::Own(lua_normalize(up_to(query, ARGS_READ))),
            Text::ArgsWide if query.len() <= ARGS_READ => Kept::Is(Text::Args),
            Text::ArgsWide => Kept::Own(lua_normalize(up_to(query, LINE_READ))),
        }
    }
}

impl Texts {
    /// Whether it is there already: then it costs nothing.
    pub(crate) fn made(&self, t: Text) -> bool {
        self.0[t as usize].get().is_some()
    }

    pub(crate) fn get(&self, t: Text, q: &Asked) -> &[u8] {
        match self.0[t as usize].get_or_init(|| t.make(q, self)) {
            Kept::Own(v) => v,
            Kept::Is(t) => self.get(*t, q), // which is itself
        }
    }
}

/// `strip_data_uri`: where a `data:` URI starts in a path: `data:`, a media type of 59
/// bytes at most, `,`.
fn data_uri_at(path: &[u8]) -> Option<usize> {
    let of = |c: &u8| c.is_ascii_alphanumeric() || b"-+./;= ".contains(c);
    let named = |s: &[u8]| {
        let n = s.iter().take(60).position(|c| *c == b',')?;
        s[..n].iter().all(of).then_some(())
    };
    let at = path.windows(5).enumerate().filter(|(_, w)| *w == b"data:");
    at.map(|(i, _)| i).find(|i| named(&path[i + 5..]).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_uri_in_a_path() {
        let at = |s: &str| data_uri_at(s.as_bytes());
        assert_eq!(at("/a/data:image/png;base64,AAAA"), Some(3));
        assert_eq!(at("/a/data:,x"), Some(3));
        assert_eq!(at("/a/data:b"), None);
        assert_eq!(at("/a/Data:text/html,x"), None);
        // a second one, behind one that is none
        assert_eq!(at("/data:<,data:text/html,x"), Some(8));
        // the `,` is the 64th byte from its `d` on, or one more
        assert_eq!(at(&format!("/data:{},", "a".repeat(59))), Some(1));
        assert_eq!(at(&format!("/data:{},", "a".repeat(60))), None);
    }
}
