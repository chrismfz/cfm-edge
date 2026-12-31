//! The first steps of a request (cfm-edge's NATIVE-FLOW.md, step 2), in their order. What each asks is the caller's to answer
//! ([`Edge`]), and is asked only when its turn comes. The order is what keeps a banned client out:
//!
//! 1. the bypass list (`challenge_waf_bypass.conf`): a CDN passes; a crawler passes but where its site is under lockdown;
//! 2. a banned client behind a trusted proxy is refused, before every exemption below;
//! 3. whom CFM leaves alone, and the node itself, pass;
//! 4. a plain fetch under `/.well-known/` passes;
//! 5. a user agent under an emergency rule is refused, or throttled;
//! 6. a fingerprint the operator denies is refused. One that is to be challenged goes on, with that said.

use crate::{Policy, UaAction};

/// The bypass list's word on a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listed {
    No,
    Crawler,
    Cdn,
}

pub trait Edge {
    fn listed(&mut self) -> Listed;
    /// The site is under lockdown.
    fn locked_down(&mut self) -> bool;
    /// The Site Cache has a policy for this site's pages: a crawler gets them from its own copies.
    fn pages(&mut self) -> bool;
    fn banned(&mut self) -> bool;
    fn alone(&mut self) -> bool;
    /// It comes from the node's own address.
    fn own(&mut self) -> bool;
    fn well_known(&mut self) -> bool;
    fn ua(&mut self) -> Option<UaAction>;
    /// A rule that throttles is over its limit. Asked once, for asking counts.
    fn throttled(&mut self) -> bool;
    fn policy(&mut self) -> Option<Policy>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not for here: `cfm.lua` takes all of its steps.
    Leave,
    /// To the site, unchecked.
    Pass(Pass),
    Refuse(Refuse),
    /// On to the steps after these. `held`: a crawler whose site is under lockdown; `floor`: what the fingerprint's policy asks for.
    On { held: bool, floor: Option<Policy> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    Crawler,
    Cdn,
    Alone,
    Own,
    WellKnown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refuse {
    Banned,
    Ua,
    Throttled,
    Fingerprint,
}

pub fn front(e: &mut impl Edge) -> Verdict {
    let held = match e.listed() {
        Listed::No => false,
        Listed::Cdn => return Verdict::Pass(Pass::Cdn),
        Listed::Crawler if e.locked_down() => true,
        Listed::Crawler if e.pages() => return Verdict::Leave,
        Listed::Crawler => return Verdict::Pass(Pass::Crawler),
    };
    if e.banned() {
        return Verdict::Refuse(Refuse::Banned);
    }
    if e.alone() {
        return Verdict::Pass(Pass::Alone);
    }
    if e.own() {
        return Verdict::Pass(Pass::Own);
    }
    if e.well_known() {
        return Verdict::Pass(Pass::WellKnown);
    }
    match e.ua() {
        Some(UaAction::Block) => return Verdict::Refuse(Refuse::Ua),
        Some(UaAction::Throttle) if e.throttled() => return Verdict::Refuse(Refuse::Throttled),
        _ => (),
    }
    match e.policy() {
        Some(Policy::Deny) => Verdict::Refuse(Refuse::Fingerprint),
        floor => Verdict::On { held, floor },
    }
}

impl Verdict {
    /// The word for it in `$cfm_flow`, which CFM's `cfm.lua` reads.
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Leave => "",
            Verdict::Pass(Pass::Crawler) => "crawler",
            Verdict::Pass(Pass::Cdn) => "cdn",
            Verdict::Pass(Pass::Alone) => "alone",
            Verdict::Pass(Pass::Own) => "own",
            Verdict::Pass(Pass::WellKnown) => "well-known",
            Verdict::Refuse(Refuse::Banned) => "ban",
            Verdict::Refuse(Refuse::Ua) => "ua-block",
            Verdict::Refuse(Refuse::Throttled) => "ua-throttle",
            Verdict::Refuse(Refuse::Fingerprint) => "fp-deny",
            Verdict::On { held: false, floor } => match floor {
                Some(Policy::Challenge) => "on:challenge",
                Some(Policy::ChallengeV2) => "on:challenge_v2",
                _ => "on:",
            },
            Verdict::On { held: true, floor } => match floor {
                Some(Policy::Challenge) => "held:challenge",
                Some(Policy::ChallengeV2) => "held:challenge_v2",
                _ => "held:",
            },
        }
    }
}

const SCRIPTS: [&[u8]; 16] = [
    b"php", b"phtml", b"pht", b"phar", b"phps", b"cgi", b"fcgi", b"pl", b"plx", b"ppl", b"perl", b"py", b"asp", b"aspx", b"jsp", b"shtml",
];

/// An extension of the path, at its end or before another dot or a slash, that a server runs. `path` in lower case.
pub fn has_script(path: &[u8]) -> bool {
    path.split(|&c| c == b'/').any(|part| {
        part.split(|&c| c == b'.').skip(1).any(|ext| {
            SCRIPTS.contains(&ext) || ext.strip_prefix(b"php").is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
        })
    })
}

/// A plain fetch under `/.well-known/`: GET or HEAD of a file, no query, nothing a server runs; and the discovery of CalDAV and
/// CardDAV. `path` is decoded, `target` the bytes of the request line: they have to be the same, for the site is sent `target`.
/// CFM's log engine has the same test (`isWellKnownChallengeExempt`), and `tests/wellknown.txt` is of both.
pub fn well_known(method: &[u8], path: &[u8], args: &[u8], target: &[u8]) -> bool {
    const UNDER: &[u8] = b"/.well-known/";
    if !path.get(..UNDER.len()).is_some_and(|p| p.eq_ignore_ascii_case(UNDER)) || !args.is_empty() || target != path || path.ends_with(b"/") {
        return false;
    }
    let path = path.to_ascii_lowercase();
    let read = matches!(method, b"GET" | b"HEAD");
    if matches!(&path[UNDER.len()..], b"caldav" | b"carddav") && (read || matches!(method, b"PROPFIND" | b"OPTIONS")) {
        return true;
    }
    read && !has_script(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_fetches() {
        let mut n = 0;
        for line in include_str!("../tests/wellknown.txt").lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let args = if f[2] == "-" { "" } else { f[2] };
            let target = match (f.get(4), args) {
                (Some(raw), _) => raw.to_string(),
                (None, "") => f[1].to_string(),
                (None, a) => format!("{}?{a}", f[1]),
            };
            assert_eq!(well_known(f[0].as_bytes(), f[1].as_bytes(), args.as_bytes(), target.as_bytes()), f[3] == "1", "{line}");
            n += 1;
        }
        assert!(n > 30);
        assert!(!well_known(b"GET", b"", b"", b""));
    }

    /// Every answer there can be, and what was asked.
    #[derive(Clone, Debug)]
    struct All {
        listed: Listed,
        yes: [bool; 7], // locked_down, pages, banned, alone, own, well_known, throttled
        ua: Option<UaAction>,
        policy: Option<Policy>,
        asked: Vec<&'static str>,
    }

    impl All {
        fn ask(&mut self, i: usize, what: &'static str) -> bool {
            self.asked.push(what);
            self.yes[i]
        }
    }

    impl Edge for All {
        fn listed(&mut self) -> Listed {
            self.listed
        }
        fn locked_down(&mut self) -> bool {
            self.ask(0, "lockdown")
        }
        fn pages(&mut self) -> bool {
            self.ask(1, "pages")
        }
        fn banned(&mut self) -> bool {
            self.ask(2, "ban")
        }
        fn alone(&mut self) -> bool {
            self.ask(3, "alone")
        }
        fn own(&mut self) -> bool {
            self.ask(4, "own")
        }
        fn well_known(&mut self) -> bool {
            self.ask(5, "well-known")
        }
        fn ua(&mut self) -> Option<UaAction> {
            self.asked.push("ua");
            self.ua
        }
        fn throttled(&mut self) -> bool {
            self.ask(6, "throttled")
        }
        fn policy(&mut self) -> Option<Policy> {
            self.asked.push("policy");
            self.policy
        }
    }

    /// The rules that must hold whatever else is true of a request.
    #[test]
    fn the_order() {
        for bits in 0..128u32 {
            for listed in [Listed::No, Listed::Crawler, Listed::Cdn] {
                for ua in [None, Some(UaAction::Throttle), Some(UaAction::Block)] {
                    for policy in [None, Some(Policy::Challenge), Some(Policy::ChallengeV2), Some(Policy::Deny)] {
                        let yes = core::array::from_fn(|i| bits >> i & 1 == 1);
                        let mut e = All { listed, yes, ua, policy, asked: vec![] };
                        let got = front(&mut e);
                        let [locked, pages, banned, alone, own, known, over] = yes;
                        let free = listed == Listed::Cdn || listed == Listed::Crawler && !locked;
                        let seen = format!("{e:?} {got:?}");
                        assert_eq!(got == Verdict::Leave, listed == Listed::Crawler && !locked && pages, "{seen}");
                        assert_eq!(got == Verdict::Refuse(Refuse::Banned), banned && !free, "{seen}");
                        if !free && !banned {
                            assert_eq!(matches!(got, Verdict::Pass(_)), alone || own || known, "{seen}");
                        }
                        if !free && !banned && !alone && !own && !known {
                            let ua_no = ua == Some(UaAction::Block) || ua == Some(UaAction::Throttle) && over;
                            assert_eq!(matches!(got, Verdict::Refuse(_)), ua_no || policy == Some(Policy::Deny), "{seen}");
                            if let Verdict::On { held, floor } = got {
                                assert_eq!((held, floor), (listed == Listed::Crawler, policy), "{seen}");
                            }
                        }
                        // counting is done only where a rule throttles, and at most once
                        let n = e.asked.iter().filter(|a| **a == "throttled").count();
                        assert!(n <= 1 && (n == 0 || ua == Some(UaAction::Throttle)), "{seen}");
                    }
                }
            }
        }
    }
}
