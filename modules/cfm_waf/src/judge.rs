//! What is done with a request's hits (NATIVE-WAF-DECIDE.md): which count here, what each
//! asks for, which is the headline. It took the place of the `check()` of CFM's Lua (its
//! edge-native/0021-waf-verdict), which tests/judge.rs still holds it to.
//!
//! The rules are gone through by their place (`cfm.pos` of the rules file). A block ends
//! it, but for what stands at the end; a block whose ban is held waits until the rules
//! that ban have spoken, or it would be the headline in front of them and nobody would be
//! banned. A rule that is like the others has its reason in the file (`cfm.say`); one that
//! is not has a function here.
use crate::json::Value;
use crate::request::Asked;
use crate::rules::{escape, first_header, ENGINE};
use crate::tf::lua_space;
use crate::Hit;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    #[default]
    Disabled,
    Logonly,
    Challenge,
    ChallengeV2,
    ChallengeClick,
    Block,
}

impl Mode {
    const ALL: [(&'static str, Mode); 6] = [
        ("disabled", Mode::Disabled),
        ("logonly", Mode::Logonly),
        ("challenge", Mode::Challenge),
        ("challenge_v2", Mode::ChallengeV2),
        ("challenge_click", Mode::ChallengeClick),
        ("block", Mode::Block),
    ];

    pub fn of(s: &str) -> Option<Mode> {
        Mode::ALL.iter().find(|(n, _)| *n == s).map(|(_, m)| *m)
    }

    pub fn name(self) -> &'static str {
        Mode::ALL[self as usize].0
    }

    fn challenges(self) -> bool {
        self > Mode::Logonly && self < Mode::Block
    }
}

/// Where the late rules begin: those whose block does not ban, but for a few that never
/// meet one. A rule that bans belongs in front.
pub const LATE: u32 = 5000;
/// Where a held block that waited is recorded.
const WAITED: u32 = 6000;
/// From here on a rule is asked behind a block too.
pub const LAST: u32 = 9000;
/// The hits that were kept for the end, in this order, behind 334 to 336.
const KEPT: u32 = 9500;
/// The last of a block that waits.
const WAITED_LAST: u32 = 9700;
/// The second look at a longer body.
const WIDER: u32 = 9750;
/// 605 in the path.
const CRLF_PATH: u32 = 9850;
/// Of a rule without a place: the last of those that ban, or of all that may block.
const NO_PLACE: u32 = LATE - 1;
const NO_PLACE_HELD: u32 = LAST - 1;

/// How a rule is judged, from the rules file.
#[derive(Clone, Debug)]
struct Judged {
    id: u32,
    pos: u32,
    /// the file says where
    placed: bool,
    family: String,
    mode: Mode,
    modes: Vec<(String, Mode)>,
    hold: bool,
    /// by tag (`*`: of any other); without one, family and tag
    say: Vec<(String, String)>,
    /// it stands down where an installer uploads its archive
    not_on_installer: bool,
    on_body: bool,
}

const JETPACK: [([u8; 4], u32); 8] = [
    ([122, 248, 245, 244], 32),
    ([54, 217, 201, 243], 32),
    ([54, 232, 116, 4], 32),
    ([192, 0, 80, 0], 20),
    ([192, 0, 96, 0], 20),
    ([192, 0, 112, 0], 20),
    ([195, 234, 108, 0], 22),
    ([192, 0, 64, 0], 18),
];

/// What a node sets for itself.
#[derive(Clone, Debug)]
pub struct Node {
    pub modes: HashMap<u32, Mode>,
    pub block_ttl: u32,
    pub default_ttl: u32,
    /// `auth_ttl_sec`: 501
    pub login_ttl: u32,
    /// `auth_wp_login_head_ttl_sec`, `auth_wp_login_noua_ttl_sec`: 502
    pub head_ttl: u32,
    pub no_ua_ttl: u32,
    /// `auth_xmlrpc_multicall_ttl_sec`, `auth_xmlrpc_pingback_ttl_sec`, `xmlrpc_post_ttl_sec`
    pub multicall_ttl: u32,
    pub pingback_ttl: u32,
    pub xmlrpc_ttl: u32,
    pub bad_ua_min_score: u32,
    /// the most that rule 501 does to a client without a proxy in front
    pub login_direct: Mode,
    /// the most that rule 416 does in a multipart body
    pub php_multipart: Mode,
    /// where Jetpack calls from: a network and its bits
    pub jetpack: Vec<(Ipv4Addr, u32)>,
    /// of a rule that counts: in how many seconds, and from which request on
    pub logins: (u32, u32),
    pub heads: (u32, u32),
    pub xmlrpc: (u32, u32),
}

impl Node {
    /// `None`: it is no rule that counts.
    pub fn limit(&self, id: u32) -> Option<(u32, u32)> {
        match id {
            501 => Some(self.logins),
            502 => Some(self.heads),
            512 => Some(self.xmlrpc),
            _ => None,
        }
    }

    /// One setting of a node's own, by the name that CFM has for it, or the number of a rule, whose mode it
    /// is. `false`: none that this engine knows, or no value for it, and nothing is changed.
    pub fn set(&mut self, name: &str, value: &str) -> bool {
        fn put<T>(to: &mut T, value: Option<T>) -> bool {
            value.map(|v| *to = v).is_some()
        }
        let number = || value.parse::<u32>().ok();
        // a window's time in milliseconds is 32 bits too
        let window = || number().filter(|n| (1..=86_400).contains(n));
        if let Ok(id) = name.parse::<u32>() {
            return Mode::of(value).map(|m| self.modes.insert(id, m)).is_some();
        }
        match name {
            "block_ttl_sec" => put(&mut self.block_ttl, number()),
            "default_ttl_sec" => put(&mut self.default_ttl, number()),
            "auth_ttl_sec" => put(&mut self.login_ttl, number()),
            "auth_wp_login_head_ttl_sec" => put(&mut self.head_ttl, number()),
            "auth_wp_login_noua_ttl_sec" => put(&mut self.no_ua_ttl, number()),
            "auth_xmlrpc_multicall_ttl_sec" => put(&mut self.multicall_ttl, number()),
            "auth_xmlrpc_pingback_ttl_sec" => put(&mut self.pingback_ttl, number()),
            "xmlrpc_post_ttl_sec" => put(&mut self.xmlrpc_ttl, number()),
            "bad_ua_min_score" => put(&mut self.bad_ua_min_score, number()),
            "auth_burst_direct_mode" => put(&mut self.login_direct, Mode::of(value)),
            "php_file_body_multipart_mode" => put(&mut self.php_multipart, Mode::of(value)),
            "auth_window_sec" => put(&mut self.logins.0, window()),
            "auth_burst_threshold" => put(&mut self.logins.1, number()),
            "auth_wp_login_head_window_sec" => put(&mut self.heads.0, window()),
            "auth_wp_login_head_threshold" => put(&mut self.heads.1, number()),
            "xmlrpc_post_window_sec" => put(&mut self.xmlrpc.0, window()),
            "xmlrpc_post_threshold" => put(&mut self.xmlrpc.1, number()),
            // "a.b.c.d/n", with a comma between two; empty: nobody is Jetpack
            "xmlrpc_jetpack_nets" => {
                let net = |s: &str| {
                    let (ip, bits) = s.trim().split_once('/')?;
                    Some((ip.parse().ok()?, bits.parse().ok().filter(|n| *n <= 32)?))
                };
                put(&mut self.jetpack, value.split(',').filter(|s| !s.trim().is_empty()).map(net).collect())
            }
            _ => false,
        }
    }
}

impl Default for Node {
    fn default() -> Node {
        Node {
            modes: HashMap::new(),
            block_ttl: 10,
            default_ttl: 600,
            login_ttl: 600,
            head_ttl: 600,
            no_ua_ttl: 600,
            multicall_ttl: 1800,
            pingback_ttl: 1800,
            xmlrpc_ttl: 1800,
            bad_ua_min_score: 4,
            login_direct: Mode::ChallengeV2,
            php_multipart: Mode::Block,
            jetpack: JETPACK.iter().map(|(n, bits)| (Ipv4Addr::from(*n), *bits)).collect(),
            logins: (20, 8),
            heads: (20, 3),
            xmlrpc: (60, 6),
        }
    }
}

/// What the judge asks its caller for on the way. Asking may count, so each question is
/// asked where CFM's Lua asks it, and at most once.
pub trait Host {
    /// Counts this request for a rule that counts (501, 502, 512); is the client over?
    fn over(&mut self, id: u32, kind: &str) -> bool;
    /// The hits in more of the body than the rules read, if there is more.
    fn wider(&mut self) -> Vec<Hit>;
    /// What the rules say of the body of a request that is no POST, as if it were one's: the hits of those on
    /// a request, and of those on a body ([`Asked::as_post`]).
    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>);
    /// The name of the file that a rule's hit is in, at this byte of the body.
    fn file_name(&mut self, id: u32, at: usize) -> Option<Vec<u8>>;
    /// The upload is WordPress's own media library's.
    fn wordpress_media(&mut self) -> bool;
}

/// What a site sets for itself: the rules it excludes, and those that do another thing there than elsewhere
/// (NATIVE-WAF-EXCLUDES.md, "Another mode").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Site {
    /// `Disabled`: the rule is excluded
    rules: HashMap<u32, Mode>,
    /// the most that a rule not named does
    most: Option<Mode>,
}

impl Site {
    /// As CFM's Lua hands it over from `cfm_waf_excluded_v1`: a rule's number, and above its 16 bits what the rule
    /// does there, 0: nothing. The number 0 is for every rule not named, and only to log. What is neither changes
    /// nothing: the rule does what it does elsewhere.
    pub fn read(list: &[u32]) -> Site {
        let mut s = Site::default();
        for v in list {
            match (v & 0xffff, Mode::ALL.get((v >> 16) as usize).map(|(_, m)| *m)) {
                (0, Some(Mode::Logonly)) => s.most = Some(Mode::Logonly),
                (0, _) | (_, None) => {}
                (id, Some(mode)) => {
                    s.rules.insert(id, mode);
                }
            }
        }
        s
    }

    /// A rule and what it does, as [`Site::read`] takes it.
    pub fn entry(id: u32, mode: Mode) -> u32 {
        id & 0xffff | (mode as u32) << 16
    }

    fn excludes(&self, id: u32) -> bool {
        self.rules.get(&id) == Some(&Mode::Disabled)
    }

    /// What the site has the rule do, by its number. 333 is 329 with a login's cookie, and 613 stands down where 604 is
    /// off: what is set for the first is the most for the second too, or who is let go by the one would meet the other.
    fn named(&self, id: u32) -> Option<Mode> {
        let first = match id {
            333 => 329,
            613 => 604,
            _ => id,
        };
        self.rules.get(&id).or_else(|| self.rules.get(&first)).copied().filter(|m| *m != Mode::Disabled)
    }

    /// The most that the rule does here, where the site says so.
    fn most(&self, id: u32) -> Option<Mode> {
        self.named(id).or(self.most.filter(|_| !self.rules.contains_key(&id)))
    }

    /// The rule's mode here; `own`: as it is elsewhere on this node. What is off there, no site switches on.
    fn mode(&self, id: u32, own: Mode) -> Mode {
        match self.rules.get(&id) {
            _ if own == Mode::Disabled => own,
            Some(Mode::Disabled) => own,
            Some(m) => *m,
            None => self.most(id).map_or(own, |m| own.min(m)),
        }
    }

    /// Without what is only another mode; `None`: there is none.
    fn elsewhere(&self) -> Option<Site> {
        let off = |m: &Mode| *m == Mode::Disabled;
        if self.most.is_none() && self.rules.values().all(off) {
            return None;
        }
        Some(Site { rules: self.rules.iter().filter(|(_, m)| off(m)).map(|(id, m)| (*id, *m)).collect(), most: None })
    }
}

/// The names of the request's host that only the node can tell.
#[derive(Clone, Copy, Debug, Default)]
pub struct Names {
    /// one of a panel's proxy subdomains
    pub panel: bool,
    /// a panel's web disk, on a node where these names reach the panel
    pub webdisk: bool,
}

pub struct Case<'a> {
    pub asked: &'a Asked<'a>,
    pub names: Names,
    /// the hits of the rules on a request, and which could not say
    pub request: &'a [Hit],
    pub request_nr: &'a [u32],
    /// of those on a body, near and past; empty without a body
    pub body: &'a [Hit],
    pub body_nr: &'a [u32],
    /// what the site sets for itself
    pub site: &'a Site,
    /// the site's owner switched the WAF off: named vulnerabilities and webshells only
    pub critical_only: bool,
    pub node: &'a Node,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub id: u32,
    pub action: Mode,
    pub ttl: u32,
    pub reason: Vec<u8>,
    /// Where the site sets what this rule does: what it does without that. `Disabled`: it would say nothing.
    pub was: Option<Mode>,
}

impl Recorded {
    /// It refuses only because the site says so: a refusal there, and no ban on the whole node for it.
    pub fn raised(&self) -> bool {
        self.action == Mode::Block && self.was.is_some_and(|w| w != Mode::Block)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// in the order they were found
    pub hits: Vec<Recorded>,
    /// which of them heads it
    pub head: Option<usize>,
    /// What is to be logged of a rule, every time: that a rule logs a client once a minute
    /// is the caller's.
    pub evidence: Vec<(u32, Vec<u8>)>,
}

impl Verdict {
    pub fn headline(&self) -> Option<&Recorded> {
        self.head.map(|i| &self.hits[i])
    }
}

/// What CFM does with a challenge of a client who has solved one: `block` or `logonly`, of any and of a
/// family of high risk (`waf_after_clearance_challenge`, `waf_after_clearance_high_risk`).
#[derive(Clone, Copy, Debug)]
pub struct After {
    pub challenge: Mode,
    pub high_risk: Mode,
}

impl After {
    /// Another challenge would only loop.
    fn safe(self) -> After {
        let or = |m: Mode, or: Mode| if m.challenges() { or } else { m };
        After { challenge: or(self.challenge, Mode::Logonly), high_risk: or(self.high_risk, Mode::Block) }
    }
}

/// The verdict on a client who has solved a challenge: another would only loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cleared {
    /// which of the hits heads it
    pub head: usize,
    pub action: Mode,
    /// it was a challenge
    pub converted: bool,
}

/// As a line of evidence is logged.
pub fn evidence_text(v: &[u8]) -> String {
    let plain = |c: &u8| match c {
        b'"' | b'\\' => '?',
        b' '..=b'~' => char::from(*c),
        _ => '?',
    };
    v.iter().take(200).map(plain).collect()
}

const HIGH_RISK: [&str; 13] = [
    "WAF_RCE",
    "WAF_UPLOAD_CONTENT",
    "WAF_UPLOAD_FNAME",
    "WAF_UPLOAD_OBFUSCATION",
    "WAF_CMD_PAYLOAD",
    "WAF_B64_INJECT",
    "WAF_SHELLSHOCK",
    "WAF_PHP_WEBSHELL_BODY",
    "WAF_WEBSHELL",
    "WAF_TRAVERSAL",
    "WAF_XXE",
    "WAF_CVE",
    "WAF_BACKDOOR",
];
/// Of those families, what says little of a client who solved a challenge.
const LOW_RISK: [&[u8]; 4] = [
    b"WAF_CVE:CVE_2026_154967:YOOTHEME:TOKEN",
    b"WAF_BACKDOOR:NUMERIC_XOR_OBFUSCATION",
    b"WAF_WEBSHELL:TOOL:adminer.php",
    b"WAF_WEBSHELL:TOOL:ws.php",
];
/// What stays on where a site's owner switched the WAF off.
pub const KEPT_FAMILIES: [&str; 3] = ["WAF_CVE", "WAF_WEBSHELL", "WAF_UNREAD"];

fn family_of(reason: &[u8]) -> &[u8] {
    reason.split(|c| *c == b':').next().unwrap_or_default()
}

fn among(families: &[&str], reason: &[u8]) -> bool {
    families.iter().any(|f| f.as_bytes() == family_of(reason))
}

pub fn high_risk(reason: &[u8]) -> bool {
    !LOW_RISK.contains(&reason) && among(&HIGH_RISK, reason)
}

/// Rules of a request that speak of its body: nothing without one.
const OF_A_BODY: [u32; 3] = [418, 419, 420];
/// Their time does not follow their mode.
const DEFAULT_TTL: [u32; 3] = [306, 337, 801];
/// The first of them that hits is the only one.
const COMMAND: std::ops::RangeInclusive<u32> = 312..=317;
/// The rules of 427 and 428's kinds: they say nothing where one of these has.
const OWNERS: [(&str, &[u32]); 7] = [
    ("SQL", &[301, 309, 319]),
    ("LOOKUP", &[328]),
    ("READ", &[305, 307, 701]),
    ("SHELL", &[322, 323, 324, 325, 327]),
    ("PERSIST", &[322, 323, 324, 325, 327]),
    ("FETCH", &[322, 323, 324, 325, 327]),
    ("MINER", &[322, 323, 324, 325, 327]),
];
const IN_BASE64: [u32; 2] = [304, 338];
/// Whose code rule 444 found further on, by its tag; 434 of any other.
const HIDDEN: [(&str, u32); 8] = [
    ("B64_PHP_OPENER", 438),
    ("JS_HEX_OPENER", 437),
    ("CHAR_POOL_BUILDER", 431),
    ("DECODE_CHAIN", 436),
    ("NUMERIC_XOR_OBFUSCATION", 439),
    ("FORM_CHAR_POOL", 431),
    ("FORM_DECODE_CHAIN", 436),
    ("FORM_JS_HEX_OPENER", 437),
];
const HIDES: [u32; 6] = [431, 434, 436, 437, 438, 439];
/// The rules on a body that an installer's page does not switch off.
const ON_INSTALLER: [u32; 5] = [405, 412, 416, 437, 438];
const UNANSWERED: u32 = 614;
/// Rules that count, whose hit alone says nothing but for some of 502's ([`only_counts`]).
const COUNTS: [u32; 3] = [501, 502, 512];
/// 502's tag that it counts, where nothing else speaks against the request.
const LOGIN_HEAD: &str = "AUTH_WP_LOGIN_HEAD";
/// The rules that also go by what was found past the part that the others read.
const READ_FURTHER: [u32; 6] = [426, 427, 428, 441, 442, 443];

/// The rules that do less than their mode for some of what they find, or on some pages, and not only where they block
/// (404 and 10045 do that). `tests/judge.rs` finds one that is missing here, on the pages it tries.
const DOES_LESS: [u32; 10] = [333, 416, 418, 438, 510, 605, 10011, 10028, 10036, 10042];

/// The word of 427 and 428 for what a second look at a longer body found; its rules stand behind it.
const WIDE: &[u8] = b"WIDE";

/// What waits, in the order it is recorded.
#[derive(Default)]
struct Waiting {
    oversize: Option<Held>,
    session: Option<Held>,
    cookie: Option<Held>,
    held: Vec<Held>,
    pingback: Option<Held>,
    bad_ua: Option<Held>,
    /// 201's is behind every other block
    bad_ua_last: bool,
}

struct Held {
    id: u32,
    mode: Mode,
    ttl: u32,
    word: Vec<u8>,
    reason: Vec<u8>,
}

/// The hits of a body, as `$cfm_waf_hits` says them ([`crate::RuleSet::line`]): the judge is
/// given the line, for that of a POST put back after a challenge comes from another place.
#[derive(Debug, Default)]
pub struct Line {
    pub hits: Vec<Hit>,
    pub nr: Vec<u32>,
}

impl Line {
    /// `None`: not a line of these rules, or not a whole one.
    pub fn read(line: &[u8], set: &str) -> Option<Line> {
        let line = std::str::from_utf8(line).ok()?;
        let mut words = line.split(' ');
        if words.next()? != "v=1" || words.next()?.strip_prefix("set=")? != set || words.next()? != "done=1" {
            return None;
        }
        let mut l = Line::default();
        for (i, word) in words.enumerate() {
            if let Some(ids) = word.strip_prefix("nr=").filter(|_| i == 0) {
                for id in ids.split(',') {
                    let id = id.parse().ok().filter(|id| !l.nr.contains(id))?;
                    l.nr.push(id);
                }
                continue;
            }
            let (id, rest) = word.split_once(':')?;
            let mut parts = rest.split(';');
            let tag = parts.next()?;
            let _target = parts.next()?.strip_prefix("t=")?;
            let mut next = parts.next()?;
            let mut key = None;
            if let Some(k) = next.strip_prefix("k=") {
                key = Some(unescape(k)?);
                next = parts.next()?;
            }
            let hit = Hit {
                id: id.parse().ok()?,
                tag: tag.into(),
                target: "line",
                key,
                offset: next.strip_prefix("o=")?.parse().ok()?,
                past: match parts.next()? {
                    "past=0" => false,
                    "past=1" => true,
                    _ => return None,
                },
                value: Vec::new(),
                number: 0,
            };
            let twice = l.hits.iter().any(|h| (h.id, h.past) == (hit.id, hit.past));
            if parts.next().is_some() || twice || tag.is_empty() || (!hit.past && l.nr.contains(&hit.id)) {
                return None;
            }
            l.hits.push(hit);
        }
        Some(l)
    }
}

/// `%XX` alone: what [`escape`] writes.
fn unescape(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        out.push(match c {
            b'%' => {
                let mut digit = || char::from(b.next()?).to_digit(16);
                (digit()? * 16 + digit()?) as u8
            }
            c => c,
        });
    }
    Some(out)
}

/// The rules, by their place.
#[derive(Clone, Debug, Default)]
pub struct Judge {
    rules: Vec<Judged>,
    at: HashMap<u32, usize>,
    problems: Vec<String>,
}

fn get<'v>(m: &'v [(String, Value)], key: &str) -> Option<&'v Value> {
    m.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

impl Judge {
    /// From the rules of a file whose shape was read already. What this engine does not
    /// know of a rule costs that rule: without a mode it is none, without a place that it
    /// understands it stands where a rule without one does. Both are in `problems`, if the
    /// rule has a `cfm`; not for one that says it is for a newer engine: this one asks no such
    /// rule.
    pub fn read(rules: &Value) -> Judge {
        let mut j = Judge::default();
        let mut taken = HashMap::new();
        let list = if let Value::Arr(l) = rules { &l[..] } else { &[] };
        for r in list {
            let Value::Obj(r) = r else {
                j.problems.push("a rule: expected an object".into());
                continue;
            };
            // nor of one that does not say how it is judged
            let newer = matches!(get(r, "engine_min"), Some(Value::Int(n)) if *n > i64::from(ENGINE));
            let bare = get(r, "cfm").is_none();
            let mut problems = Vec::new();
            if let Some(rule) = judged(r, &mut problems) {
                if rule.placed {
                    if let Some(other) = taken.insert(rule.pos, rule.id) {
                        problems.push(format!("cfm.pos: {} is rule {other}'s", rule.pos));
                    }
                }
                if j.at.insert(rule.id, 0).is_none() {
                    j.rules.push(rule);
                } else {
                    problems.push("twice".into());
                }
            }
            if !newer && !bare {
                let id = if let Some(Value::Int(id)) = get(r, "id") { *id } else { 0 };
                j.problems.extend(problems.into_iter().map(|p| format!("rule {id}: {p}")));
            }
        }
        j.rules.sort_by_key(|r| (r.pos, r.id));
        j.at = j.rules.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
        j
    }

    /// What of the file this judge could not take as it stands.
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// The rules as they are asked, for a list that shows a move in a diff.
    pub fn order(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.rules.iter().map(|r| (r.pos, r.id))
    }

    /// Its block bans nobody.
    pub fn held(&self, id: u32) -> bool {
        self.rule(id).is_some_and(|r| r.hold)
    }

    fn rule(&self, id: u32) -> Option<&Judged> {
        self.at.get(&id).map(|i| &self.rules[*i])
    }

    pub fn judge(&self, case: &Case, host: &mut dyn Host) -> Verdict {
        let Some(elsewhere) = case.site.elsewhere() else {
            return self.verdict(case, None, host);
        };
        // first as if the site had set no mode, for what its hits would have done
        let mut once = Once { host, over: HashMap::new(), wider: None, as_post: None };
        let was = self.verdict(&Case { site: &elsewhere, ..*case }, None, &mut once);
        self.verdict(case, Some(&was.hits), &mut once)
    }

    fn verdict(&self, case: &Case, was: Option<&[Recorded]>, host: &mut dyn Host) -> Verdict {
        let mut run = self.run(case, was, host);
        run.all();
        run.out
    }

    fn run<'r, 'a>(&'r self, case: &'r Case<'a>, was: Option<&'r [Recorded]>, host: &'r mut dyn Host) -> Run<'r, 'a> {
        Run {
            was,
            judge: self,
            case,
            host,
            out: Verdict::default(),
            top: Mode::Disabled,
            late: false,
            waiting: Waiting::default(),
            tool: None,
            xor: None,
            token: None,
            real_pingback: false,
        }
    }
}

impl Judge {
    /// The same verdict on a client who has solved a challenge. `None`: there is no hit.
    pub fn cleared(&self, v: &Verdict, after: After) -> Option<Cleared> {
        let after = after.safe();
        let said = self.cleared_by_headline(v, after)?;
        // A challenge of high risk is not let go for one that stands in front of it and says less: the first of them, of
        // those that ban if there is one. (One that the site asked for is over once it is solved.)
        if !v.hits[v.head?].action.challenges() || said.action >= after.high_risk {
            return Some(said);
        }
        let risky = |h: &&Recorded| h.action.challenges() && h.was.is_none() && high_risk(&h.reason);
        let first = |bans: bool| v.hits.iter().position(|h| risky(&h) && !(bans && self.held(h.id)));
        let other = first(true).or_else(|| first(false));
        Some(other.map_or(said, |head| Cleared { head, action: after.high_risk, converted: true }))
    }

    fn cleared_by_headline(&self, v: &Verdict, after: After) -> Option<Cleared> {
        let head = v.head?;
        let hit = &v.hits[head];
        let held = |id: u32| self.held(id);
        if hit.action.challenges() && v.hits.iter().any(|h| h.was.is_some()) {
            // A challenge that the site asked for is over once it is solved. Another hit is what it is only where it would
            // head the verdict without the site's modes; or, where one of them lets this client go (the rule does less, or
            // its challenge refuses elsewhere, solved or not), without the rules that they are for.
            let solved = |h: &Recorded| if high_risk(&h.reason) { after.high_risk } else { after.challenge };
            let less = |h: &Recorded| h.was.is_some_and(|w| w > h.action || (w.challenges() && solved(h) == Mode::Block));
            let lets_go = v.hits.iter().any(less);
            let mut natural: Option<(usize, Mode)> = None;
            for (i, h) in v.hits.iter().enumerate().filter(|(_, h)| !lets_go || h.was.is_none()) {
                let does = h.was.unwrap_or(h.action);
                let behind = natural.is_some_and(|(b, m)| stands_behind(h.id, does, m, &v.hits[b].reason));
                if natural.is_none_or(|(_, m)| does > m) && !behind {
                    natural = Some((i, does));
                }
            }
            let theirs = natural.filter(|(i, m)| m.challenges() && v.hits[*i].was.is_none());
            let theirs = theirs.map(|(i, _)| i).or((hit.was.is_none()).then_some(head));
            let (head, action) = theirs.map_or((head, Mode::Logonly), |i| (i, solved(&v.hits[i])));
            return Some(Cleared { head, action, converted: true });
        }
        if hit.action == Mode::Block {
            // a block without a ban: a challenge behind it that is a block now, and bans, is what
            // the ban is for
            let quiet = self.rule(hit.id).is_some() && (held(hit.id) || hit.id == 201 || hit.raised());
            let louder = |h: &Recorded| h.action.challenges() && h.was.is_none() && !held(h.id) && high_risk(&h.reason);
            let other = v.hits.iter().position(louder).filter(|_| quiet && after.high_risk != Mode::Logonly);
            return Some(Cleared { head: other.unwrap_or(head), action: Mode::Block, converted: false });
        }
        if !hit.action.challenges() {
            return Some(Cleared { head, action: hit.action, converted: false });
        }
        let action = if high_risk(&hit.reason) { after.high_risk } else { after.challenge };
        Some(Cleared { head, action, converted: true })
    }

    /// For a request that the judge fell over: the most that one of its hits does, by the modes, here and
    /// for a client who has solved a challenge. Never less than the judge would have said (`tests/judge.rs`,
    /// `never_less_when_it_falls_over`): a sender must not get through by it. Left out are a login that is only
    /// counted ([`only_counts`]), for that hit alone says nothing, and 614's own. It is 614's hit, a rule that bans nobody by itself, and
    /// none of the rules that hit is named: which of them it was is what could not be said.
    /// It asks nobody: where the file has modes by a word that only the caller could make whole ([`Run::words`]), it takes
    /// the most that one of them says, and where a second look at a longer body would do more than log, that it found something.
    pub fn strongest(&self, case: &Case, after: After) -> (Verdict, Option<Cleared>) {
        let after = after.safe();
        let mut nobody = Nobody;
        let mut run = self.run(case, None, &mut nobody);
        let (mut most, mut most_cleared, mut would) = (Mode::Disabled, Mode::Disabled, Mode::Disabled);
        let mut count = |rule: &Judged, word: &[u8], reason: &[u8], mode: Mode, elsewhere: Mode| {
            let set = case.site.most(rule.id);
            would = would.max(Run::at_most(rule, word, elsewhere));
            let does = Run::at_most(rule, word, mode);
            let does = set.map_or(does, |m| does.min(m));
            most = most.max(does);
            most_cleared = most_cleared.max(match does {
                m if !m.challenges() => m,
                _ if set.is_some() => Mode::Logonly,
                _ if high_risk(reason) => after.high_risk,
                _ => after.challenge,
            });
        };
        let of_body = case.body.iter().filter(|h| !h.past || READ_FURTHER.contains(&h.id)).map(|h| (h, true));
        for (h, of_body) in case.request.iter().map(|h| (h, false)).chain(of_body) {
            let Some(rule) = self.rule(h.id).filter(|_| (of_body || !only_counts(h)) && h.id != UNANSWERED && !case.site.excludes(h.id)) else {
                continue;
            };
            let elsewhere = run.own(h.id);
            let mode = run.mode(h.id);
            if mode == Mode::Disabled || (case.critical_only && !KEPT_FAMILIES.contains(&&rule.family[..])) {
                continue;
            }
            // as the judge reads it; where that is what fell over, by its bare tag
            let said = catch_unwind(AssertUnwindSafe(|| {
                let word = match of_body {
                    false if h.id == 502 => h.tag.as_bytes().to_vec(),
                    false if h.id == 511 => without_real(&run.word(h)?).to_vec(),
                    false => run.word(h)?.into_owned(),
                    true if h.past => format!("{}_PAST", h.tag).into_bytes(),
                    true if h.id == 416 => format!("{}_{}", h.tag, run.body_class()).into_bytes(),
                    true => run.body_word(h.id, &h.tag, h.offset),
                };
                let words = Run::words(rule, word).into_iter();
                Some(words.map(|w| (run.reason(h.id, &w), w)).collect::<Vec<_>>())
            }));
            match said {
                Ok(None) => {}
                Ok(Some(all)) => all.iter().for_each(|(reason, word)| count(rule, word, reason, mode, elsewhere)),
                Err(_) => {
                    let reason = [rule.family.as_bytes(), b":", h.tag.as_bytes()].concat();
                    count(rule, h.tag.as_bytes(), &reason, mode, elsewhere);
                }
            }
        }
        // the second look only logs, but for what the file has for its word
        let longer = case.asked.body.is_some_and(|b| b.len() > case.asked.body_budget);
        let id = run.looks_wider();
        if let Some(rule) = self.rule(id).filter(|_| longer && !case.critical_only && !run.off(id) && !run.skipped(id)) {
            for word in Run::words(rule, WIDE.to_vec()) {
                if Run::at_most(rule, &word, Mode::Logonly) > Mode::Logonly {
                    count(rule, &word, b"WAF_PADDED:WIDE", Mode::Logonly, Mode::Logonly);
                }
            }
        }
        if most == Mode::Disabled {
            return Default::default();
        }
        let ttl = if most == Mode::Block { case.node.block_ttl } else { case.node.default_ttl };
        let hit = Recorded { id: UNANSWERED, action: most, ttl, reason: b"WAF_UNREAD:JUDGE".to_vec(), was: Some(would).filter(|w| *w != most) };
        let cleared = Cleared { head: 0, action: most_cleared, converted: most.challenges() };
        (Verdict { hits: vec![hit], head: Some(0), evidence: Vec::new() }, Some(cleared))
    }

    /// Where even the rules could not be asked, for something in the request made the engine fall over:
    /// rule 614's hit, by its own mode, unless the vhost excludes it, and logged only for a client who
    /// has solved a challenge, as each of that rule's.
    pub fn nothing_said(&self, node: &Node, site: &Site, after: After) -> (Verdict, Option<Cleared>) {
        let own = node.modes.get(&UNANSWERED).copied().or(self.rule(UNANSWERED).map(|r| r.mode)).unwrap_or(Mode::ChallengeV2);
        let mode = site.mode(UNANSWERED, own);
        if mode == Mode::Disabled || site.excludes(UNANSWERED) {
            return Default::default();
        }
        let ttl = if mode == Mode::Block { node.block_ttl } else { node.default_ttl };
        let hit = Recorded { id: UNANSWERED, action: mode, ttl, reason: b"WAF_UNREAD:ENGINE".to_vec(), was: site.most(UNANSWERED).map(|_| own) };
        let solved = if hit.was.is_some() { Mode::Logonly } else { after.challenge };
        let cleared = Cleared { head: 0, action: if mode.challenges() { solved } else { mode }, converted: mode.challenges() };
        (Verdict { hits: vec![hit], head: Some(0), evidence: Vec::new() }, Some(cleared))
    }

    /// The rules that could not say for a reason of ours, for the log: of `nr`, those that no hit of
    /// 614 (its list of rules, how many they were) says of the request.
    pub fn silent(&self, nr: &[u32], named: Option<(&[u8], usize)>) -> Vec<u32> {
        let ids: Vec<u32> = named.map_or(Vec::new(), |(l, _)| numbers(l));
        if named.is_some_and(|(_, n)| n > ids.len()) {
            return Vec::new();
        }
        let mut left: Vec<u32> = nr.iter().copied().filter(|id| !ids.contains(id) && self.rule(*id).is_some()).collect();
        left.sort_unstable();
        left
    }
}

/// Asks each question once, for two verdicts on one request.
struct Once<'h> {
    host: &'h mut dyn Host,
    over: HashMap<(u32, String), bool>,
    wider: Option<Vec<Hit>>,
    as_post: Option<(Vec<Hit>, Vec<Hit>)>,
}

impl Host for Once<'_> {
    fn over(&mut self, id: u32, kind: &str) -> bool {
        let host = &mut *self.host;
        *self.over.entry((id, kind.into())).or_insert_with(|| host.over(id, kind))
    }

    fn wider(&mut self) -> Vec<Hit> {
        self.wider.get_or_insert_with(|| self.host.wider()).clone()
    }

    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>) {
        self.as_post.get_or_insert_with(|| self.host.as_post()).clone()
    }

    fn file_name(&mut self, id: u32, at: usize) -> Option<Vec<u8>> {
        self.host.file_name(id, at)
    }

    fn wordpress_media(&mut self) -> bool {
        self.host.wordpress_media()
    }
}

/// Answers nothing: what stands in for a verdict asks nobody.
struct Nobody;

impl Host for Nobody {
    fn over(&mut self, _: u32, _: &str) -> bool {
        false
    }

    fn wider(&mut self) -> Vec<Hit> {
        Vec::new()
    }

    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>) {
        Default::default()
    }

    fn file_name(&mut self, _: u32, _: usize) -> Option<Vec<u8>> {
        None
    }

    fn wordpress_media(&mut self) -> bool {
        false
    }
}

/// 614 stands for a rule that could not say; where a client who solved a challenge is still refused by the headline there
/// is, that is what it is told.
fn stands_behind(id: u32, mode: Mode, head: Mode, reason: &[u8]) -> bool {
    id == UNANSWERED && mode < Mode::Block && head.challenges() && high_risk(reason)
}

/// A hit on a request that says nothing until the caller has counted it. 502 has others: what no browser sends is challenged
/// at once. (A hit on a body is never counted.)
fn only_counts(h: &Hit) -> bool {
    match h.id {
        502 => h.tag == LOGIN_HEAD && h.number == 0,
        id => COUNTS.contains(&id),
    }
}

/// 511's tag: what is behind it says whose call it is.
fn without_real(word: &[u8]) -> &[u8] {
    word.strip_suffix(b":REAL").unwrap_or(word)
}

/// Of 201's word.
fn score(word: &[u8]) -> Option<u32> {
    word.rsplit(|c| *c == b'=').next().and_then(|n| std::str::from_utf8(n).ok()?.parse().ok())
}

fn numbers(l: &[u8]) -> Vec<u32> {
    let digits = l.split(|c| !c.is_ascii_digit()).filter(|s| !s.is_empty());
    digits.filter_map(|s| std::str::from_utf8(s).ok()?.parse().ok()).collect()
}

/// `None`: it cannot be judged at all.
fn judged(r: &[(String, Value)], problems: &mut Vec<String>) -> Option<Judged> {
    let text = |v: &Value| if let Value::Str(s) = v { Some(s.to_string()) } else { None };
    let id = match get(r, "id") {
        Some(Value::Int(n)) => u32::try_from(*n).ok(),
        _ => None,
    };
    let mode = get(r, "mode").and_then(text).and_then(|m| Mode::of(&m));
    let family = match get(r, "tags") {
        Some(Value::Arr(l)) => l.first().and_then(text),
        _ => None,
    };
    let (Some(id), Some(mode), Some(family)) = (id, mode, family) else {
        problems.push("no id, no mode this engine knows, or no family".into());
        return None;
    };
    let mut modes = Vec::new();
    if let Some(Value::Obj(by)) = get(r, "modes") {
        for (tag, m) in by {
            match text(m).and_then(|m| Mode::of(&m)) {
                Some(m) => modes.push((tag.to_string(), m)),
                None => problems.push(format!("modes.{tag}")),
            }
        }
    }
    let hold = matches!(get(r, "hold"), Some(Value::Bool(true)));
    let mut j = Judged {
        id,
        pos: if hold { NO_PLACE_HELD } else { NO_PLACE },
        placed: false,
        family,
        mode,
        modes,
        hold,
        say: Vec::new(),
        not_on_installer: false,
        on_body: get(r, "phase").and_then(text).is_none_or(|p| p == "body") || OF_A_BODY.contains(&id),
    };
    let none = Vec::new();
    let cfm = match get(r, "cfm") {
        Some(Value::Obj(c)) => c,
        None => &none,
        Some(_) => {
            problems.push("cfm: expected an object".into());
            &none
        }
    };
    for (key, v) in cfm {
        match (&key[..], v) {
            ("pos", Value::Int(n)) if (1..10_000).contains(n) => (j.pos, j.placed) = (*n as u32, true),
            ("say", Value::Str(s)) => j.say.push(("*".into(), s.to_string())),
            ("say", Value::Obj(by)) if by.iter().all(|(_, s)| matches!(s, Value::Str(_))) => {
                j.say.extend(by.iter().filter_map(|(tag, s)| Some((tag.to_string(), text(s)?))));
            }
            ("not_on", Value::Str(s)) if &s[..] == "installer" => j.not_on_installer = true,
            _ => problems.push(format!("cfm.{key}: not in this engine")),
        }
    }
    // its family is who may be banned for it, and what a site's owner cannot switch off
    let known = j.say.len();
    j.say.retain(|(_, s)| family_of(s.as_bytes()) == j.family.as_bytes());
    if j.say.len() < known {
        problems.push(format!("cfm.say: not of its family {}", j.family));
    }
    Some(j)
}

struct Run<'r, 'a> {
    judge: &'r Judge,
    case: &'r Case<'a>,
    /// the hits of the same request without the site's own modes, where it has some
    was: Option<&'r [Recorded]>,
    host: &'r mut dyn Host,
    out: Verdict,
    top: Mode,
    late: bool,
    waiting: Waiting,
    /// kept for the end: an owner's own tool, mathematics that look like code, a token
    tool: Option<Held>,
    xor: Option<Held>,
    token: Option<Held>,
    real_pingback: bool,
}

/// One stop on the way.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stop {
    Rule(u32),
    Waited,
    Kept,
    WaitedLast,
    Wider,
    CrlfPath,
}

fn lower(b: &[u8]) -> Vec<u8> {
    b.to_ascii_lowercase()
}

fn has(b: &[u8], s: &str) -> bool {
    memchr::memmem::find(b, s.as_bytes()).is_some()
}

fn join(ids: &[u32]) -> String {
    ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
}

impl Run<'_, '_> {
    fn all(&mut self) {
        let case = self.case;
        let mut stops = vec![
            (WAITED, Stop::Waited),
            (KEPT, Stop::Kept),
            (WAITED_LAST, Stop::WaitedLast),
            (WIDER, Stop::Wider),
        ];
        let mut seen: Vec<u32> = case.request.iter().chain(case.body).map(|h| h.id).collect();
        seen.sort_unstable();
        seen.dedup();
        for id in seen {
            if let Some(r) = self.judge.rule(id) {
                stops.push((r.pos, Stop::Rule(id)));
            }
            if id == 605 {
                stops.push((CRLF_PATH, Stop::CrlfPath));
            }
        }
        stops.sort_unstable();
        let mut ended = false;
        for (pos, stop) in stops {
            if pos < LAST && ended {
                continue;
            }
            self.late |= pos >= LATE && !ended;
            let blocks = match stop {
                Stop::Rule(id) => self.rule(id),
                Stop::Waited => self.waited(),
                Stop::Kept => self.kept(),
                Stop::WaitedLast => self.waited_last(),
                Stop::Wider => self.wider(),
                Stop::CrlfPath => self.crlf_path(),
            };
            ended |= blocks;
        }
    }

    // ── What the rules ask of the hits ─────────────────────────────────────

    fn mode(&self, id: u32) -> Mode {
        self.case.site.mode(id, self.own(id))
    }

    /// As it is elsewhere on this node.
    fn own(&self, id: u32) -> Mode {
        let own = self.case.node.modes.get(&id).copied();
        own.or(self.judge.rule(id).map(|r| r.mode)).unwrap_or_default()
    }

    fn off(&self, id: u32) -> bool {
        self.mode(id) == Mode::Disabled
    }

    fn skipped(&self, id: u32) -> bool {
        self.case.site.excludes(id)
    }

    fn request(&self, id: u32) -> Option<&Hit> {
        self.case.request.iter().find(|h| h.id == id)
    }

    fn near(&self, id: u32) -> Option<&Hit> {
        self.case.body.iter().find(|h| h.id == id && !h.past)
    }

    fn past(&self, id: u32) -> Option<&Hit> {
        self.case.body.iter().find(|h| h.id == id && h.past)
    }

    /// The rule hit, and is not switched off here; an exclude changes nothing.
    fn spoke(&self, id: u32) -> bool {
        !self.off(id) && self.request(id).is_some_and(|h| self.word(h).is_some())
    }

    /// Counts; nobody to count, nobody over.
    fn over(&mut self, id: u32, kind: &str) -> bool {
        self.case.asked.client.is_some_and(|c| !c.is_empty()) && self.host.over(id, kind)
    }

    fn ttl(&self, mode: Mode) -> u32 {
        if mode == Mode::Block {
            self.case.node.block_ttl
        } else {
            self.case.node.default_ttl
        }
    }

    // ── And of the request ─────────────────────────────────────────────────

    fn uri(&self) -> &[u8] {
        self.case.asked.uri.unwrap_or_default()
    }

    fn header(&self, name: &str) -> &[u8] {
        first_header(self.case.asked.headers, name.as_bytes())
    }

    /// A POST with a body.
    fn posted(&self) -> bool {
        self.case.asked.method.eq_ignore_ascii_case(b"post") && self.has_body()
    }

    fn has_body(&self) -> bool {
        self.case.asked.body.is_some_and(|b| !b.is_empty())
    }

    fn body_len(&self) -> usize {
        self.case.asked.body.map_or(0, <[u8]>::len)
    }

    /// Where an installer uploads an archive of PHP: its page, or an editor of code.
    fn installer(&self) -> bool {
        let uri = lower(self.uri());
        if uri.starts_with(b"/wp-json/code-snippets/") || uri.starts_with(b"/wp-json/string-locator/") {
            return true;
        }
        if uri != b"/wp-admin/update.php" {
            return false;
        }
        let query = lower(self.case.asked.query.unwrap_or_default());
        query.split(|c| *c == b'&').any(|p| {
            [&b"action=upload-plugin"[..], b"action=upload-theme"].iter().any(|a| {
                p.strip_prefix(*a).is_some_and(|rest| !rest.first().is_some_and(u8::is_ascii_alphanumeric))
            })
        })
    }

    /// A Joomla component's upload of assets, where no PHP belongs.
    fn asset_upload(&self) -> bool {
        let mut hay = b"&".to_vec();
        hay.extend(lower(self.case.asked.query.unwrap_or_default()));
        hay.push(b'&');
        hay.extend(lower(self.uri()));
        let after = |what: &str| {
            memchr::memmem::find_iter(&hay, what.as_bytes())
                .filter(|i| *i > 0 && matches!(hay[*i - 1], b'?' | b'&'))
                .map(|i| hay.get(i + what.len()).copied())
                .collect::<Vec<_>>()
        };
        let named = |c: &Option<u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_');
        after("option=com_").iter().any(named) && !after("task=asset.upload").is_empty()
    }

    /// In `/wp-admin/`, and there in one of its two scripts for the public.
    fn wp_admin(&self) -> (bool, bool) {
        let admin = self.uri().starts_with(b"/wp-admin/");
        (admin, admin && (has(self.uri(), "admin-ajax.php") || has(self.uri(), "admin-post.php")))
    }

    fn logged_in(&self) -> bool {
        has(&lower(self.case.asked.cookie.unwrap_or_default()), "wordpress_logged_in_")
    }

    fn webdav(&self) -> bool {
        has(&lower(self.uri()), "/remote.php/") || self.case.names.webdisk
    }

    /// `/cpsess<digits>/`
    fn panel_session(path: &[u8]) -> Option<&[u8]> {
        let rest = path.strip_prefix(b"/cpsess")?;
        let n = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        rest.get(n..)?.strip_prefix(b"/").filter(|_| n > 0)
    }

    /// A panel's own page for a backup: its path names one.
    fn panel_backup(&self) -> bool {
        self.uri().strip_prefix(b"/get").is_some_and(|rest| {
            let name = &rest[..rest.iter().take_while(|c| c.is_ascii_lowercase()).count()];
            name.ends_with(b"backup") && rest.get(name.len()) == Some(&b'/')
        })
    }

    /// Someone in an administrator's page, or with a login: their HTML is their own.
    fn xss_admin(&self) -> bool {
        let uri = lower(self.uri());
        let sent = self.case.asked.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(b"authorization"));
        self.logged_in()
            || sent
            || (has(&uri, "/wp-admin/") && !has(&uri, "/wp-admin/admin-ajax.php") && !has(&uri, "/wp-admin/admin-post.php"))
            || has(&uri, "/administrator/")
            || has(&uri, "/site_admin/")
            || (Self::panel_session(&uri).is_some() && self.case.names.panel)
    }

    /// The site's own page or program sent it.
    fn xss_own_client(&self) -> bool {
        if lower(self.uri()).ends_with(b"/xmlrpc.php") {
            return true;
        }
        let from = |name: &str| url_host(self.header(name));
        let (referer, origin) = (from("referer"), from("origin"));
        let mut host = host_of(self.header("host"));
        if self.header("host").is_empty() {
            host = host_of(self.case.asked.host.unwrap_or_default());
        }
        let same = |of: &Option<Vec<u8>>| of.as_ref().is_some_and(|h| same_site(h, &host));
        if !host.is_empty() && (same(&referer) || same(&origin)) {
            return true;
        }
        if referer.is_none() && origin.is_none() {
            let site = lower(self.header("sec-fetch-site"));
            if site == b"same-origin" || site == b"same-site" {
                return true;
            }
        }
        self.case.asked.headers.iter().any(|(n, v)| {
            let n = lower(n);
            let key = n.ends_with(b"apikey") || n.ends_with(b"api-key");
            let token = n.starts_with(b"x-") && n.ends_with(b"token") && !has(&n, "csrf") && !has(&n, "xsrf");
            (has(&n, "signature") || key || token) && v.iter().any(|c| !matches!(c, b' ' | b'\t'))
        })
    }

    /// The word for the type of a body that is a PHP file.
    fn body_class(&self) -> &'static str {
        let ct = lower(self.header("content-type"));
        let media = trim(&ct);
        if ct.is_empty() {
            "NONE"
        } else if media.starts_with(b"multipart/") {
            "MULTIPART"
        } else {
            let of = [
                ("application/octet-stream", "OCTET"),
                ("x-www-form-urlencoded", "FORM"),
                ("json", "JSON"),
                ("xml", "XML"),
                ("text/", "TEXT"),
            ];
            of.iter().find(|(s, _)| has(&ct, s)).map_or("OTHER", |(_, c)| c)
        }
    }

    /// Webmail's upload of an attachment, in a panel.
    fn roundcube_upload(&self) -> bool {
        let Some(raw) = self.case.asked.raw_uri else {
            return false;
        };
        let path = raw.split(|c| *c == b'?').next().unwrap_or_default();
        let plain = !path.contains(&b'%')
            && !has(path, "//")
            && !path.split(|c| *c == b'/').skip(1).any(|s| s == b"." || s == b"..");
        Self::panel_session(path).is_some_and(|p| p.starts_with(b"3rdparty/roundcube/"))
            && plain
            && self.case.names.panel
            && self.case.asked.query.unwrap_or_default().split(|c| *c == b'&').any(|p| {
                p.strip_prefix(b"_action=upload").is_some_and(|rest| rest.first().is_none_or(|c| *c == 0))
            })
    }

    // ── A hit's word: its tag as the reason has it ─────────────────────────

    /// `None`: not a hit here.
    fn word<'h>(&self, h: &'h Hit) -> Option<Cow<'h, [u8]>> {
        let n = h.number;
        let with = |sep: &str, more: &[u8]| Some([h.tag.as_bytes(), sep.as_bytes(), more].concat().into());
        let counted = |sep: &str| with(sep, n.to_string().as_bytes());
        let tag = Some(Cow::from(h.tag.as_bytes()));
        let jetpack = || n >= 2 && self.case.asked.client.is_some_and(|c| within(c, &self.case.node.jetpack));
        match h.id {
            102 if n > 0 => counted("_"),
            104 if self.webdav() => None,
            201 => {
                let n = if n == 0 { 99 } else { n };
                (n >= self.case.node.bad_ua_min_score).then(|| [h.tag.as_bytes(), format!(":score={n}").as_bytes()].concat().into())
            }
            307 if n == 1 => with("+EXTERNAL", b""),
            308 => with(":", &h.value[..h.value.len().min(32)]),
            321 => match h.tag.strip_prefix("PROXY_HDR_SQLI_") {
                Some(name) if !name.is_empty() => Some(format!("PROXY_HDR_SQLI:{}", name.to_lowercase().replace('_', "-")).into_bytes().into()),
                _ => tag,
            },
            330 if self.xss_admin() || self.xss_own_client() => None,
            337 if n == 1 => with(":CFW", b""),
            410 | 413 => with(":", &h.value),
            447 if self.case.names.webdisk => None,
            502 if n == 0 => with(":COUNTS", b""),
            510..=512 if jetpack() => None,
            511 if n % 2 == 1 => with(":REAL", b""),
            530 | 531 if n == 1 => with("+IN_APP", b""),
            604 if h.tag == "CT_CHARSET_BYPASS" => with(":", &h.value[..h.value.len().min(32)]),
            609 if n > 0 => counted(":"),
            701 if h.tag == "SSRF_FTP" && self.uri().starts_with(b"/wp-admin/") => None,
            10011 if n == 1 && !self.off(10042) => None,
            10032 if n > 0 => counted(":len="),
            10033 if h.tag == "GARBLED_STOP_TRUNC" => Some(b"GARBLED_STOP:rest=trunc"[..].into()),
            10033 if n > 0 => counted(":rest="),
            10042 if h.tag == "OVERSIZE_WP_LOGGED_IN" => Some(b"OVERSIZE:WP_LOGGED_IN"[..].into()),
            _ => tag,
        }
    }

    /// The word of a rule on a body.
    fn body_word(&mut self, id: u32, tag: &str, at: usize) -> Vec<u8> {
        match id {
            403 | 405 => obfuscated(tag).into_bytes(),
            401 | 414 => {
                let name = self.host.file_name(id, 0).map_or(Vec::new(), |n| {
                    let shown = n.iter().map(|c| if c.is_ascii_control() { b'.' } else { *c });
                    std::iter::once(b':').chain(shown.take(64)).collect()
                });
                let kind = tag.strip_prefix("UPLOAD_FNAME_");
                match kind.filter(|k| !k.is_empty() && k.bytes().all(|c| c.is_ascii_uppercase() || c == b'_')) {
                    Some(kind) => {
                        let dot = if ["HTACCESS", "HTPASSWD", "ENV"].contains(&kind) { "." } else { "" };
                        let kind = kind.to_lowercase().replace('_', ".");
                        [format!("UPLOAD_FNAME:{dot}{kind}").as_bytes(), &name].concat()
                    }
                    None => [tag.as_bytes(), &lower(&name)].concat(),
                }
            }
            415 => {
                let tag = tag.strip_suffix("_CHANCE").map_or(tag.into(), |t| format!("{t}_DEEP"));
                let ext = self.extension(id, at);
                format!("{tag}:{ext}").into_bytes()
            }
            _ => tag.into(),
        }
    }

    fn extension(&mut self, id: u32, at: usize) -> String {
        let Some(name) = self.host.file_name(id, at) else {
            return "-".into();
        };
        let name = lower(&name);
        let n = name.iter().rev().take_while(|c| c.is_ascii_alphanumeric()).count();
        let dotted = n > 0 && name.len() > n && name[name.len() - n - 1] == b'.';
        let ext = if dotted { &name[name.len() - n..] } else { b"none" };
        ext.iter().take(8).map(|c| char::from(*c)).collect()
    }

    // ── Recording ──────────────────────────────────────────────────────────

    /// The mode of a tag, where the rule has one for it. On a node that set another mode
    /// for the rule it only softens, and only where it softens the shipped one.
    fn tag_mode(rule: &Judged, word: &[u8], mode: Mode) -> Mode {
        let until = |end: &[u8]| &word[..word.iter().position(|c| end.contains(c)).unwrap_or(word.len())];
        let own = [word, until(b":"), until(b":+")]
            .iter()
            .find_map(|w| rule.modes.iter().find(|(t, _)| t.as_bytes() == *w).map(|(_, m)| *m));
        match own {
            None => mode,
            Some(own) if mode == rule.mode || (own <= rule.mode && own < mode) => own,
            Some(_) => mode,
        }
    }

    /// The most that a hit with this word does in a mode of its rule.
    fn does(rule: &Judged, word: &[u8], mode: Mode) -> Mode {
        match Self::tag_mode(rule, word, mode) {
            // these two block whatever their mode, but where it only logs
            m if m > Mode::Logonly && (rule.id == 607 || (rule.id == 201 && (score(word).is_some_and(|n| n >= 99) || has(word, "URI_")))) => Mode::Block,
            m => m,
        }
    }

    /// The same, where the judge may hand on less than `mode` for what a rule found (`DOES_LESS`). Where that is the
    /// mode the file has for the rule, a tag that the file has above it counts again.
    fn at_most(rule: &Judged, word: &[u8], mode: Mode) -> Mode {
        let does = Self::does(rule, word, mode);
        if !DOES_LESS.contains(&rule.id) || rule.mode == Mode::Disabled || rule.mode >= mode {
            return does;
        }
        does.max(Self::does(rule, word, rule.mode))
    }

    /// The words that a hit may have for the modes of the file. Most have the one. The others go on with what nobody was asked
    /// for, a file's name (401, 414), its ending (415) or rules (448, `WIDE`): any that the file names, or one that it does not.
    fn words(rule: &Judged, word: Vec<u8>) -> Vec<Vec<u8>> {
        let open = match rule.id {
            401 | 414 | 448 => &word[..],
            415 => word.strip_suffix(b":-").unwrap_or(&word),
            427 | 428 if word == WIDE => &word[..],
            _ => return vec![word],
        };
        let open = [open, b":"].concat();
        let named = rule.modes.iter().map(|(t, _)| t.as_bytes()).filter(|t| t.starts_with(&open));
        let mut all: Vec<Vec<u8>> = named.map(<[u8]>::to_vec).collect();
        // (no text of the file's has this byte)
        all.push([&open[..], b"\xff"].concat());
        all.push(word);
        all
    }

    /// Does it end the check?
    fn record(&mut self, id: u32, mode: Mode, ttl: u32, word: &[u8], reason: Vec<u8>) -> bool {
        let (mut mode, mut ttl) = (mode, ttl);
        if let Some(rule) = self.judge.rule(id) {
            // a site's own mode is the most the rule does there, whatever a tag of it would
            let own = Self::tag_mode(rule, word, mode).min(self.case.site.most(id).unwrap_or(Mode::Block));
            if own != mode {
                if own == Mode::Block || mode == Mode::Block {
                    ttl = self.ttl(own);
                }
                mode = own;
            }
            let hold = rule.hold;
            if mode == Mode::Block && !self.late && (hold || self.before(id, &reason).is_some_and(|m| m != Mode::Block)) {
                self.waiting.held.push(Held { id, mode, ttl, word: word.into(), reason });
                return false;
            }
        }
        if mode == Mode::Disabled || self.skipped(id) || (self.case.critical_only && !among(&KEPT_FAMILIES, &reason)) {
            return false;
        }
        let was = self.before(id, &reason);
        let before = self.out.headline();
        let stays = before.is_some_and(|b| stands_behind(id, mode, b.action, &b.reason));
        // of those that only log, the one that would have done the most
        let more = mode == Mode::Logonly && self.top == mode && was > before.and_then(|b| b.was).or(Some(Mode::Logonly));
        self.out.hits.push(Recorded { id, action: mode, ttl, reason, was });
        if (mode > self.top || more) && !stays {
            self.top = mode;
            self.out.head = Some(self.out.hits.len() - 1);
        }
        mode == Mode::Block
    }

    /// What this hit does without the site's own modes; `None`: it sets none for the rule. Where another rule's block
    /// then stood before it, that is what the rule does when it alone hits: whoever meets both must not get by the ban.
    fn before(&mut self, id: u32, reason: &[u8]) -> Option<Mode> {
        self.case.site.most(id)?;
        let find = |hits: &[Recorded]| {
            let mut its = hits.iter().filter(|h| h.id == id);
            let first = its.clone().next();
            its.find(|h| h.reason == reason).or(first).map(|h| h.action)
        };
        if let Some(m) = find(self.was?) {
            return Some(m);
        }
        let only = |hits: &[Hit]| -> Vec<Hit> { hits.iter().filter(|h| h.id == id).cloned().collect() };
        let site = self.case.site.elsewhere().unwrap_or_default();
        let case = Case { site: &site, request: &only(self.case.request), body: &only(self.case.body), ..*self.case };
        Some(find(&self.judge.verdict(&case, None, &mut *self.host).hits).unwrap_or_default())
    }

    fn record_held(&mut self, h: Held) -> bool {
        self.record(h.id, h.mode, h.ttl, &h.word, h.reason)
    }

    /// Its reason, as the file says it.
    fn reason(&self, id: u32, word: &[u8]) -> Vec<u8> {
        let Some(rule) = self.judge.rule(id) else {
            return word.into();
        };
        // what is behind a + is for the mode
        let shown = match id {
            307 | 530 | 531 => word.split(|c| *c == b'+').next().unwrap_or_default(),
            _ => word,
        };
        let said = rule.say.iter().find(|(t, _)| t.as_bytes() == shown).or_else(|| rule.say.iter().find(|(t, _)| t == "*"));
        match said {
            None => [rule.family.as_bytes(), b":", shown].concat(),
            Some((_, s)) => match s.split_once("{tag}") {
                None => s.as_bytes().into(),
                Some((a, b)) => [a.as_bytes(), shown, b.as_bytes()].concat(),
            },
        }
    }

    /// As nearly every rule is recorded.
    fn plain(&mut self, id: u32, mode: Mode, word: &[u8]) -> bool {
        if mode == Mode::Disabled {
            return false;
        }
        let ttl = if DEFAULT_TTL.contains(&id) { self.case.node.default_ttl } else { self.ttl(mode) };
        let reason = self.reason(id, word);
        self.record(id, mode, ttl, word, reason)
    }

    fn wait(&self, id: u32, mode: Mode, word: &[u8]) -> Option<Held> {
        Some(Held { id, mode, ttl: self.ttl(mode), word: word.into(), reason: self.reason(id, word) })
    }

    fn log(&mut self, id: u32, value: impl Into<Vec<u8>>) {
        self.out.evidence.push((id, value.into()));
    }

    // ── The rules ──────────────────────────────────────────────────────────

    fn rule(&mut self, id: u32) -> bool {
        match id {
            416 => return self.php_body(),
            426 => return self.whole_file(),
            427 | 428 | 441..=443 => return self.whole_body(id),
            444 => return self.hidden(),
            448 => return self.other_method(),
            614 => return self.unanswered(),
            _ => {}
        }
        let mode = self.mode(id);
        if mode == Mode::Disabled {
            return false;
        }
        let Some(rule) = self.judge.rule(id) else {
            return false;
        };
        if rule.on_body && (!self.posted() || (rule.not_on_installer && self.installer())) {
            return false;
        }
        if let Some((tag, at)) = self.near(id).map(|h| (h.tag.clone(), h.offset)) {
            return self.body_rule(id, mode, &tag, at);
        }
        let Some(h) = self.request(id) else {
            return false;
        };
        let (tag, value) = (h.tag.clone(), h.value.clone());
        let Some(word) = self.word(h).map(Cow::into_owned) else {
            return false;
        };
        self.request_rule(id, mode, &tag, &value, &word)
    }

    fn request_rule(&mut self, id: u32, mode: Mode, tag: &str, value: &[u8], word: &[u8]) -> bool {
        let case = self.case;
        match id {
            // PATH_CONFUSION and NESTED: what a client may do by mistake
            10011 if tag == "PATH_CONFUSION" || tag == "NESTED" => self.plain(id, Mode::Logonly, word),
            // the body behind what 10011 reads: nothing where 10011 blocks by itself (nor on a site that lets 10011
            // do less: that it is not told of here as a block by another name)
            10042 => {
                if self.request(10011).is_some_and(|h| self.word(h).is_some()) && self.own(10011) == Mode::Block {
                    return false;
                }
                let mode = if word == b"OVERSIZE" { mode } else { Mode::Logonly };
                if mode == Mode::Block {
                    self.waiting.oversize = self.wait(id, mode, word);
                    return false;
                }
                self.plain(id, mode, word)
            }
            10041 if self.request(10039).is_some() => false,
            10041 if mode == Mode::Block => {
                self.waiting.session = self.wait(id, mode, word);
                false
            }
            // the token alone runs nothing: kept for the end, or it hides what does
            10045 if tag == "TOKEN" => {
                let mode = if mode == Mode::Block { Mode::ChallengeV2 } else { mode };
                self.token = self.wait(id, mode, word);
                false
            }
            201 => self.bad_ua(mode, word),
            502 => self.login_checks(mode, tag, word),
            510 => match tag {
                "AUTH_WP_XMLRPC_MULTICALL" => {
                    let reason = self.reason(id, word);
                    self.record(id, mode, case.node.multicall_ttl, word, reason)
                }
                _ => {
                    self.plain(id, Mode::Logonly, word);
                    false
                }
            },
            511 if self.request(510).is_some_and(|h| self.word(h).is_some()) => false,
            511 => self.pingback(mode, word),
            512 => {
                if self.real_pingback || case.critical_only || !self.over(id, tag) {
                    return false;
                }
                let reason = self.reason(id, word);
                self.record(id, mode, case.node.xmlrpc_ttl, word, reason)
            }
            501 => self.logins(mode, tag, word),
            _ if COMMAND.contains(&id) && COMMAND.take_while(|n| *n < id).any(|n| self.request(n).is_some()) => false,
            333 | 329 => self.php_object(id, mode, word),
            // every mode that refuses is a block: no browser sends these
            607 if mode > Mode::Logonly => self.plain(id, Mode::Block, word),
            410 if self.request(413).is_some() => false,
            // an owner's own tool: kept for the end, or it hides what is none
            410 if tag == "TOOL" => {
                self.tool = self.wait(id, mode, word);
                false
            }
            10018 if self.request(10020).is_some() => false,
            10028 if tag == "FILE_INFO_ELSEWHERE" => self.plain(id, Mode::Logonly, word),
            10034 | 10036 => {
                if !self.skipped(id) && tag != "OVERSIZE" {
                    let label: &[u8] = if id == 10036 { b"callback=" } else { b"" };
                    self.log(id, [label, value].concat());
                }
                let mode = if id == 10036 && tag.ends_with("_HOOK") { Mode::Logonly } else { mode };
                self.plain(id, mode, word)
            }
            // read further than the rules on a body: only what was read whole refuses
            418 => {
                let sure = tag.starts_with("PAST_") && tag.ends_with("_FILE") && !tag.contains("_SG_");
                self.plain(id, if sure { mode } else { Mode::Logonly }, word)
            }
            // (where the site has 530 only log, 531 says what it says)
            531 if self.spoke(530) && !self.skipped(530) && self.case.site.most(530) != Some(Mode::Logonly) => false,
            605 if tag == "CRLF_PATH" => false,
            613 if self.off(604) || self.skipped(604) => false,
            _ => self.plain(id, mode, word),
        }
    }

    fn body_rule(&mut self, id: u32, mode: Mode, tag: &str, at: usize) -> bool {
        let mode = match id {
            // an administrator's own editor: theirs once they solved a challenge
            404 if mode == Mode::Block && has(self.uri(), "/wp-admin/") && self.logged_in() => Mode::ChallengeV2,
            414 if !self.asset_upload() => return false,
            415 if tag == "UPLOAD_PHP_TAG_CHANCE" && (self.roundcube_upload() || self.host.wordpress_media()) => return false,
            // 404 further on, by the same count
            417 if self.near(404).is_some() && !self.off(404) => return false,
            437 if self.near(438).is_some() => return false,
            437 | 438 => match self.wp_admin() {
                (true, false) => return false,
                (true, true) if id == 437 => return false,
                (true, true) => Mode::Logonly,
                _ => mode,
            },
            _ => mode,
        };
        if id == 439 {
            // a member's mathematics can look like it: kept for the end
            self.xor = self.wait(id, mode, tag.as_bytes());
            return false;
        }
        let word = self.body_word(id, tag, at);
        self.plain(id, mode, &word)
    }

    fn bad_ua(&mut self, mode: Mode, word: &[u8]) -> bool {
        let sure = score(word).is_some_and(|n| n >= 99);
        let tag = &word[..word.iter().rposition(|c| *c == b':').unwrap_or(word.len())];
        let secret = has(tag, "URI_") && !self.case.asked.body_unread && Self::panel_session(self.uri()).is_none() && !self.panel_backup();
        if (sure || secret) && mode != Mode::Logonly || mode == Mode::Block {
            self.waiting.bad_ua = self.wait(201, Mode::Block, word);
            self.waiting.bad_ua_last = !sure && mode != Mode::Block;
            return false;
        }
        self.plain(201, mode, word)
    }

    fn login_checks(&mut self, mode: Mode, tag: &str, word: &[u8]) -> bool {
        let mut ttl = self.case.node.no_ua_ttl;
        if tag == LOGIN_HEAD {
            ttl = self.case.node.head_ttl;
            let over = !self.case.critical_only && self.over(502, tag);
            if !over && word.ends_with(b":COUNTS") {
                return false;
            }
        }
        let reason = self.reason(502, tag.as_bytes());
        self.record(502, mode, ttl, tag.as_bytes(), reason)
    }

    fn logins(&mut self, mode: Mode, tag: &str, word: &[u8]) -> bool {
        let q = self.case.asked;
        if q.body_unread {
            return false;
        }
        let peer = q.peer.unwrap_or_default();
        let direct = peer.is_empty() || q.client.unwrap_or_default() == peer;
        let mode = if direct && self.case.site.named(501).is_none() { mode.min(self.case.node.login_direct) } else { mode };
        if mode == Mode::Disabled || self.case.critical_only || !self.over(501, tag) {
            return false;
        }
        let reason = self.reason(501, word);
        self.record(501, mode, self.case.node.login_ttl, word, reason)
    }

    fn pingback(&mut self, mode: Mode, word: &[u8]) -> bool {
        let tag = without_real(word);
        let excluded = self.case.critical_only || self.skipped(511);
        let mut ttl = self.case.node.pingback_ttl;
        // the call WordPress makes: a short ban, and 512 does not count it
        if tag != word && !excluded && mode > Mode::Logonly {
            ttl = self.case.node.block_ttl;
            self.real_pingback = true;
        }
        let reason = self.reason(511, tag);
        if mode == Mode::Block {
            self.waiting.pingback = Some(Held { id: 511, mode, ttl, word: tag.into(), reason });
        } else {
            self.record(511, mode, ttl, tag, reason);
        }
        false
    }

    /// 333 is 329 with a login's cookie: never stronger than it, and off with it.
    fn php_object(&mut self, id: u32, mode: Mode, word: &[u8]) -> bool {
        if id == 329 {
            return self.request(333).is_none() && self.plain(id, mode, word);
        }
        let mode = if self.skipped(329) { Mode::Disabled } else { mode.min(self.mode(329)) };
        if mode != Mode::Disabled {
            self.waiting.cookie = self.wait(id, mode, word);
        }
        false
    }

    fn php_body(&mut self) -> bool {
        let method = lower(self.case.asked.method);
        let put = (method == b"put" || method == b"patch") && !self.webdav();
        let Some(h) = self.near(416).filter(|_| self.has_body() && (method == b"post" || put)) else {
            return false;
        };
        let class = self.body_class();
        let word = format!("{}_{class}", h.tag);
        let mut mode = self.mode(416);
        if class == "MULTIPART" {
            mode = mode.min(self.case.node.php_multipart);
        }
        self.plain(416, mode, word.as_bytes())
    }

    fn whole_file(&mut self) -> bool {
        const ID: u32 = 426;
        let mode = self.mode(ID);
        let near = self.near(ID).is_some();
        let Some(h) = self.near(ID).or(self.past(ID)) else {
            return false;
        };
        let (tag, at, key) = (h.tag.clone(), h.offset, part(h));
        if mode == Mode::Disabled || !self.posted() || self.installer() {
            return false;
        }
        if !self.case.critical_only && !self.skipped(ID) {
            let value = if near { format!("ext={}", self.extension(ID, at)) } else { format!("o={at} part={key}") };
            self.log(ID, value);
        }
        self.plain(ID, mode, format!("{tag}{}", if near { "" } else { "_PAST" }).as_bytes())
    }

    /// The whole of a body, searched for what other rules look for in its start: nothing
    /// where one of them has spoken.
    fn whole_body(&mut self, id: u32) -> bool {
        let mode = self.mode(id);
        if mode == Mode::Disabled || !self.posted() || self.installer() || self.case.critical_only || self.skipped(id) {
            return false;
        }
        let padded = id < 441;
        let owned = |tag: &str| {
            let owners = if padded { OWNERS.iter().find(|(k, _)| *k == tag).map_or(&[][..], |(_, o)| o) } else { &IN_BASE64 };
            owners.iter().any(|o| self.spoke(*o))
        };
        let near = self.near(id).filter(|h| h.tag != "SQLI" && h.tag != "XSS" && !owned(&h.tag));
        let past = self.past(id).filter(|h| h.tag != "XSS" || !(self.xss_admin() || self.xss_own_client()));
        let Some(h) = near.or(past) else {
            return false;
        };
        let word = format!("{}{}", h.tag, if near.is_some() { "" } else { "_PAST" });
        let value = format!("tag={} o={} part={}", h.tag, h.offset, part(h));
        self.log(id, value);
        self.plain(id, mode, word.as_bytes())
    }

    // ── What stands behind a block too ─────────────────────────────────────

    /// The blocks that waited, one by one; the held ones all together.
    fn waited(&mut self) -> bool {
        self.late = true;
        // the first that blocks ends it; those behind it wait on, for the end
        let h = self.waiting.oversize.take();
        if self.record_waiting(h) {
            return true;
        }
        let h = self.waiting.session.take();
        if self.record_waiting(h) {
            return true;
        }
        let h = self.waiting.cookie.take_if(|h| h.mode == Mode::Block);
        if self.record_waiting(h) || self.held() {
            return true;
        }
        let h = self.waiting.pingback.take();
        if self.record_waiting(h) {
            return true;
        }
        let last = self.waiting.bad_ua_last;
        let h = self.waiting.bad_ua.take_if(|_| !last);
        self.record_waiting(h)
    }

    fn record_waiting(&mut self, h: Option<Held>) -> bool {
        h.is_some_and(|h| self.record_held(h))
    }

    fn held(&mut self) -> bool {
        let list = std::mem::take(&mut self.waiting.held);
        self.late = true;
        list.into_iter().fold(false, |blocks, h| self.record_held(h) | blocks)
    }

    fn waited_last(&mut self) -> bool {
        for h in [self.waiting.oversize.take(), self.waiting.session.take()].into_iter().flatten() {
            self.record_held(h);
        }
        self.held();
        for h in [self.waiting.pingback.take(), self.waiting.bad_ua.take(), self.waiting.cookie.take()].into_iter().flatten() {
            self.record_held(h);
        }
        false
    }

    fn kept(&mut self) -> bool {
        for h in [self.tool.take(), self.xor.take(), self.token.take()].into_iter().flatten() {
            self.record_held(h);
        }
        false
    }

    fn crlf_path(&mut self) -> bool {
        if self.request(605).is_some_and(|h| h.tag == "CRLF_PATH") && !self.off(605) {
            self.plain(605, Mode::Logonly, b"CRLF_PATH");
        }
        false
    }

    /// Would this rule do more than log here?
    fn acts(&self, id: u32) -> bool {
        let Some(rule) = self.judge.rule(id) else {
            return false;
        };
        // a site where everything only logs is to hear of what would have acted
        let named = self.case.site.named(id).is_some();
        let mode = if named { self.mode(id) } else { self.own(id) };
        // (what the site says of a rule holds for its tags that do more, too)
        mode > Mode::Logonly || (!named && mode == rule.mode && mode != Mode::Disabled && rule.modes.iter().any(|(_, m)| *m != Mode::Logonly))
    }

    /// The rules that could not say, if one of them counts here.
    fn unread(&self, ids: &[u8], n: usize, nr: &[u32], of_body: bool) -> Option<String> {
        let mut ids = numbers(ids);
        if ids.len() < n {
            ids = nr.to_vec();
            ids.sort_unstable();
        }
        let installer = of_body && self.installer();
        let counts = |id: &u32| {
            self.acts(*id)
                && !self.skipped(*id)
                && (!self.case.critical_only || self.judge.rule(*id).is_some_and(|r| KEPT_FAMILIES.contains(&&r.family[..])))
                && (!installer || ON_INSTALLER.contains(id))
                && (*id != 414 || self.asset_upload())
        };
        ids.iter().any(counts).then(|| join(&ids[..ids.len().min(16)]))
    }

    fn unanswered(&mut self) -> bool {
        const ID: u32 = UNANSWERED;
        let mode = self.mode(ID);
        if mode == Mode::Disabled || self.skipped(ID) {
            return false;
        }
        let request = self.request(ID).map(|h| (h.tag.clone(), self.unread(&h.value, h.number as usize, self.case.request_nr, false)));
        let mut body = None;
        if let Some(h) = self.near(ID).filter(|_| self.has_body()) {
            let key = h.key.clone().unwrap_or_default();
            let let_go = self.skipped(420) || self.off(420) || self.case.site.named(420) == Some(Mode::Logonly);
            if h.tag == "BODY" && let_go {
                // a body in pieces that contradict each other is what 420 refuses, and its
                // site let that go
                let rules: Vec<u8> = part(h).bytes().map(|c| if c == b'.' { b',' } else { c }).collect();
                self.log(ID, [&b"tag=BODY rules="[..], &rules, b" let_go=420"].concat());
            } else {
                body = Some((h.tag.clone(), self.unread(&key, h.offset, self.case.body_nr, true)));
            }
        }
        for (tag, rules) in [request, body].into_iter().flatten() {
            if let Some(rules) = rules {
                self.log(ID, format!("tag={tag} rules={rules}"));
                self.plain(ID, mode, tag.as_bytes());
            }
        }
        false
    }

    /// The rule that the second look is logged as.
    fn looks_wider(&self) -> u32 {
        let ct = lower(self.header("content-type"));
        if has(&ct, "urlencoded") || has(&ct, "multipart") { 427 } else { 428 }
    }

    /// The rules on a request, asked once more with more of its body. For the log.
    fn wider(&mut self) -> bool {
        if self.top == Mode::Block || self.case.critical_only {
            return false;
        }
        let id = self.looks_wider();
        if self.off(id) || self.skipped(id) {
            return false;
        }
        let mut found = self.host.wider();
        found.sort_by_key(|h| h.id);
        found.retain(|h| {
            let known = self.request(h.id).is_some_and(|b| b.tag == h.tag);
            // what this look could not say is no find
            h.id != UNANSWERED && !known && self.word(h).is_some() && !self.off(h.id) && !self.skipped(h.id)
        });
        if !found.is_empty() {
            let tags: Vec<String> = found.iter().map(|h| format!("{}:{}", h.id, h.tag)).collect();
            self.log(id, format!("wide={} len={}", tags.join(","), self.body_len()));
            let ids: Vec<u32> = found.iter().take(8).map(|h| h.id).collect();
            let word = [WIDE, b":", join(&ids).as_bytes()].concat();
            let reason = [&b"WAF_PADDED:"[..], &word].concat();
            self.record(id, Mode::Logonly, self.case.node.default_ttl, &word, reason);
        }
        false
    }

    /// The body of a request that is no POST, asked about as if it were one's. For the log: which rules it
    /// would meet. A rule that has said something of the request already is not named again.
    fn other_method(&mut self) -> bool {
        const ID: u32 = 448;
        if self.top == Mode::Block || self.case.critical_only || self.off(ID) || self.skipped(ID) {
            return false;
        }
        let Some((tag, len)) = self.request(ID).map(|h| (h.tag.clone(), h.number)) else {
            return false;
        };
        let (request, body) = self.host.as_post();
        let mut found: Vec<(u32, String)> = request.iter().filter(|h| self.word(h).is_some()).map(|h| (h.id, h.tag.clone())).collect();
        found.extend(body.into_iter().map(|h| (h.id, h.tag)));
        found.sort_unstable();
        found.dedup_by_key(|f| f.0);
        found.retain(|(id, _)| {
            let says = *id != UNANSWERED && *id != ID && !COUNTS.contains(id);
            says && self.request(*id).is_none() && self.near(*id).is_none() && !self.off(*id) && !self.skipped(*id)
        });
        if !found.is_empty() {
            let tags: Vec<String> = found.iter().take(16).map(|(id, t)| format!("{id}:{t}")).collect();
            self.log(ID, format!("method={tag} as_post={} len={len}", tags.join(",")));
            let ids: Vec<u32> = found.iter().take(8).map(|f| f.0).collect();
            self.plain(ID, self.mode(ID), format!("{tag}:{}", join(&ids)).as_bytes());
        }
        false
    }

    /// Hidden PHP further on than its six rules read.
    fn hidden(&mut self) -> bool {
        const ID: u32 = 444;
        if !self.posted() || self.top == Mode::Block || self.case.critical_only {
            return false;
        }
        let Some(tag) = self.near(ID).map(|h| h.tag.clone()) else {
            return false;
        };
        let of = HIDDEN.iter().find(|(t, _)| *t == tag).map_or(434, |(_, id)| *id);
        let (admin, public) = self.wp_admin();
        let looks = match of {
            437 => !admin,
            438 => !admin || public,
            _ => !self.installer(),
        };
        if !looks || self.out.hits.iter().any(|h| HIDES.contains(&h.id)) || self.off(ID) || self.off(of) || self.skipped(ID) || self.skipped(of) {
            return false;
        }
        self.log(ID, format!("for={of} tag={tag} len={}", self.body_len()));
        self.plain(ID, self.mode(ID), tag.as_bytes());
        false
    }
}

/// The name of a hit's part, as `$cfm_waf_hits` has it.
fn part(h: &Hit) -> String {
    h.key.as_ref().map_or("-".into(), |k| escape(k))
}

/// `OBFUSCATED_<bits>`: which signs, and what they add up to.
fn obfuscated(tag: &str) -> String {
    const SIGNS: [(&str, u32); 16] = [
        ("LONG_B64", 2),
        ("B64_600", 1),
        ("BASE64_DECODE", 2),
        ("GZ", 2),
        ("ROT13", 1),
        ("HEX2BIN", 2),
        ("PREG_EVAL", 3),
        ("CHR_STORM", 2),
        ("ATOB", 2),
        ("NEW_FUNCTION", 3),
        ("FROMCHARCODE", 2),
        ("TEXTDECODER", 1),
        ("UINT8ARRAY", 1),
        ("XOR_LOOP", 3),
        ("EVAL", 3),
        ("HEX_STORM", 2),
    ];
    let bits = tag.strip_prefix("OBFUSCATED_").filter(|b| b.len() == 4).and_then(|b| u32::from_str_radix(b, 16).ok());
    let Some(bits) = bits else {
        return tag.into();
    };
    let on: Vec<_> = SIGNS.iter().enumerate().filter(|(i, _)| bits >> i & 1 == 1).map(|(_, s)| s).collect();
    let names: Vec<&str> = on.iter().map(|s| s.0).collect();
    format!("OBFUSCATED:{}:score={}", names.join("+"), on.iter().map(|s| s.1).sum::<u32>())
}

/// Without the blanks around it, as Lua's `%s` has them.
fn trim(b: &[u8]) -> &[u8] {
    let from = b.iter().position(|c| !lua_space(*c)).unwrap_or(b.len());
    let to = b.iter().rposition(|c| !lua_space(*c)).map_or(from, |i| i + 1);
    &b[from..to]
}

/// A host's name without its port and the dot at its end, in small letters.
fn host_of(host: &[u8]) -> Vec<u8> {
    let host = trim(host);
    let colons = host.iter().filter(|c| **c == b':').count();
    let digits = |p: &[u8]| !p.is_empty() && p.iter().all(u8::is_ascii_digit);
    let bare = match host.strip_prefix(b"[").and_then(|h| h.iter().position(|c| *c == b']').map(|i| h.split_at(i))) {
        Some((name, rest)) if !name.is_empty() && (rest == b"]" || rest.strip_prefix(b"]:").is_some_and(digits)) => name,
        _ => match host.iter().position(|c| *c == b':') {
            Some(i) if colons == 1 && i > 0 && digits(&host[i + 1..]) => &host[..i],
            _ => host,
        },
    };
    let bare = lower(bare);
    bare.strip_suffix(b".").map_or(bare.clone(), <[u8]>::to_vec)
}

/// An address of one of these networks.
fn within(client: &[u8], nets: &[(Ipv4Addr, u32)]) -> bool {
    let client = client.strip_prefix(b"::ffff:").unwrap_or(client);
    let ip = std::str::from_utf8(client).ok().and_then(|s| s.parse::<Ipv4Addr>().ok());
    let apart = |ip: Ipv4Addr, net: Ipv4Addr, bits: u32| (u32::from(ip) ^ u32::from(net)).checked_shr(32 - bits.min(32)).unwrap_or(0);
    ip.is_some_and(|ip| nets.iter().any(|(net, bits)| apart(ip, *net, *bits) == 0))
}

/// The host of an address with a scheme.
fn url_host(url: &[u8]) -> Option<Vec<u8>> {
    let i = memchr::memmem::find(url, b"://")?;
    let scheme = &url[..i];
    let ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'));
    let rest = &url[i + 3..];
    let authority = &rest[..rest.iter().position(|c| matches!(c, b'/' | b'?' | b'#')).unwrap_or(rest.len())];
    if !ok || authority.is_empty() {
        return None;
    }
    Some(host_of(&authority[authority.iter().rposition(|c| *c == b'@').map_or(0, |i| i + 1)..]))
}

/// Without its first name, if two are left.
fn parent(host: &[u8]) -> Option<&[u8]> {
    let i = host.iter().position(|c| *c == b'.').filter(|i| *i > 0)?;
    let rest = &host[i + 1..];
    let inner = rest.get(1..rest.len().checked_sub(1)?)?;
    inner.contains(&b'.').then_some(rest)
}

/// The same host, one under the other, or two under one parent.
fn same_site(a: &[u8], b: &[u8]) -> bool {
    let under = |a: &[u8], b: &[u8]| a.strip_suffix(b).is_some_and(|r| r.ends_with(b"."));
    a == b || under(a, b) || under(b, a) || parent(a).is_some_and(|p| parent(b) == Some(p))
}
