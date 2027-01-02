//! What is done with an answer that came by way of the page cache, once [`crate::store`] and the cookies have been asked: may nginx
//! store it, for how long is it good, does the old copy go. And what the debug header says of a request. CFM's `cfm_cache.lua` has
//! the same in `micro_setcookie_filter` and `observe`.

use crate::marks;

/// Where nginx had the answer from (`$upstream_cache_status`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum From {
    /// fetched, and there was no copy
    Miss,
    /// fetched, to replace one
    Expired,
    /// a copy, or a way past the cache
    Other,
}

/// What was said of the answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Said {
    /// it may be stored
    pub yes: bool,
    /// it has cookies of the site's own for this visitor
    pub own: bool,
    /// how long it is good for, and how long after that it may be given as an old one
    pub secs: u64,
    pub old: u64,
}

/// The default is the closed one: nothing is stored, and nothing else is touched.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Deed {
    /// no cookie keeps it out of the cache (`$cfm_sc_unsafe` is emptied); nginx's own conditions come after
    pub clear: bool,
    /// seconds, where it is fetched and may be stored
    pub keep: Option<u64>,
    /// seconds after them, where the site has any
    pub old: Option<u64>,
    /// the copy it was to replace is not to be given any more
    pub drop: bool,
}

/// `status`: the last one that the site answered. Nothing was said of it: nothing is stored.
pub fn deed(from: From, status: u16, said: Option<&Said>) -> Deed {
    let Some(s) = said else { return Deed::default() };
    let fetched = s.yes && from != From::Other;
    Deed {
        clear: !s.own,
        keep: fetched.then_some(s.secs),
        old: (fetched && s.old > 0).then_some(s.old),
        drop: !s.yes && from == From::Expired && marks::lasts(status, true).is_some(),
    }
}

/// The version in a page's key (`$cfm_cache_gen`: `mark` and the number, a crawler's with a `c` in front); 0: none.
pub fn version(key: &[u8], mark: &[u8]) -> i64 {
    let digits = key.strip_prefix(b"c").unwrap_or(key).strip_prefix(mark).unwrap_or_default();
    if !digits.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    core::str::from_utf8(digits).ok().and_then(|d| d.parse().ok()).unwrap_or(0)
}

/// `X-CFM-Cache`, for who looks into the cache.
pub struct Look<'a> {
    /// the site's static files may come from the cache
    pub asset: bool,
    /// its pages: how long, and how long as an old copy; None: no page cache
    pub page: Option<(u64, u64)>,
    pub version: u64,
    /// `$upstream_cache_status`
    pub status: &'a [u8],
    /// of an answer that was fetched for the page cache: why it may not be stored, or that it may
    pub stored: Option<Result<(), &'a str>>,
    /// why this request had no copy asked for; None: a visitor's would
    pub why: Option<&'a str>,
}

impl Look<'_> {
    pub fn text(&self) -> String {
        let mut s = format!("observe static={} micro=", if self.asset { "on" } else { "off" });
        match self.page {
            Some((secs, 0)) => s += &format!("{secs}s"),
            Some((secs, old)) => s += &format!("{secs}s+{old}s"),
            None => s += "off",
        }
        s += &format!(" gen={}", self.version);
        if !self.status.is_empty() {
            s += " status=";
            s += &String::from_utf8_lossy(self.status);
        }
        match self.stored {
            Some(Ok(())) => s += " store=yes",
            // (a reason is a token: ASCII)
            Some(Err(why)) => s += &format!(" store=no:{}", why.get(..64).unwrap_or(why)),
            None => (),
        }
        match (self.page, self.why) {
            (Some(_), Some(why)) => s += &format!(" microcache=bypass:{why}"),
            (Some((secs, _)), None) => s += &format!(" microcache=would/{secs}s"),
            _ => (),
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YES: Said = Said { yes: true, own: false, secs: 300, old: 0 };

    #[test]
    fn what_may_be_stored() {
        for from in [From::Miss, From::Expired] {
            assert_eq!(deed(from, 200, Some(&YES)), Deed { clear: true, keep: Some(300), ..Deed::default() });
            assert_eq!(deed(from, 200, Some(&Said { old: 60, ..YES })), Deed { clear: true, keep: Some(300), old: Some(60), drop: false });
        }
        // a copy, whose tracking lines went: there is nothing to keep it for
        assert_eq!(deed(From::Other, 200, Some(&YES)), Deed { clear: true, ..Deed::default() });
    }

    #[test]
    fn what_may_not() {
        let no = Said { yes: false, own: true, secs: 300, old: 60 };
        assert_eq!(deed(From::Miss, 200, Some(&no)), Deed::default());
        assert_eq!(deed(From::Other, 200, Some(&no)), Deed::default());
        assert_eq!(deed(From::Expired, 200, Some(&no)), Deed { drop: true, ..Deed::default() });
        // another reason than a cookie is nginx's conditions' to hold
        assert_eq!(deed(From::Miss, 404, Some(&Said { own: false, ..no })), Deed { clear: true, ..Deed::default() });
        // a site in trouble, and a client who provokes it: the old copy is what helps
        for (status, goes) in [(404, true), (302, true), (500, false), (503, false), (400, false), (429, false), (0, false)] {
            assert_eq!(deed(From::Expired, status, Some(&no)).drop, goes, "{status}");
        }
    }

    /// Nothing that is not a yes without the site's cookies opens or keeps anything.
    #[test]
    fn in_doubt_nothing() {
        for from in [From::Miss, From::Expired, From::Other] {
            for status in [0, 200, 404, 500] {
                assert_eq!(deed(from, status, None), Deed::default());
                for (yes, own) in [(false, false), (false, true), (true, false), (true, true)] {
                    let d = deed(from, status, Some(&Said { yes, own, secs: 5, old: 5 }));
                    assert_eq!(d.clear, !own);
                    assert!(d.keep.is_none() || yes && from != From::Other);
                    assert!(d.old.is_none() || d.keep.is_some());
                    assert!(!d.drop || !yes && from == From::Expired);
                }
            }
        }
    }

    #[test]
    fn versions() {
        for (key, v) in [
            (&b"t211"[..], 11), (b"ct211", 11), (b"t20", 0), (b"t2", 0), (b"", 0), (b"0", 0), (b"t111", 0), (b"cct211", 0), (b"t211x", 0), (b"t2-1", 0),
            (b"t2+1", 0), (b" t21", 0), (b"t299999999999999999999", 0), (b"t21767312345678", 1_767_312_345_678),
        ] {
            assert_eq!(version(key, b"t2"), v, "{}", String::from_utf8_lossy(key));
        }
    }

    #[test]
    fn the_header() {
        let l = Look { asset: true, page: Some((300, 0)), version: 7, status: b"", stored: None, why: None };
        assert_eq!(l.text(), "observe static=on micro=300s gen=7 microcache=would/300s");
        let l = Look { asset: false, page: Some((60, 30)), status: b"MISS", stored: Some(Ok(())), why: Some("location"), ..l };
        assert_eq!(l.text(), "observe static=off micro=60s+30s gen=7 status=MISS store=yes microcache=bypass:location");
        let long = "x".repeat(70);
        let l = Look { page: None, status: b"EXPIRED", stored: Some(Err(&long)), ..l };
        assert_eq!(l.text(), format!("observe static=off micro=off gen=7 status=EXPIRED store=no:{}", &long[..64]));
    }
}
