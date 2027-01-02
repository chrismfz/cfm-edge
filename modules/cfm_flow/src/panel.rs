//! What becomes of a request on cPanel's ports (NATIVE-PANEL.md, P2), in the order of CFM's `cfm_panel.lua`. Without nginx: what is
//! known goes in, and out comes what has to be asked next, or the end, as in `middle`.
//!
//! **Whatever is not known lets the request through to cPanel**, whose own login answers then: a WAF without an answer, a policy that
//! cannot be looked up, a daemon that is away. So for what failed or is in doubt the caller says [`Waf::Nothing`], [`Policy::None`],
//! [`Said::Away`], and `Some(false)` for `denied`, `page_gone`, `left_alone` and `solved`. Never `None`: that is asked again, for ever. A request that it
//! cannot bring to an end goes to [`Where::Panel`].
//!
//! **The caller's own**, as the Lua does it: the cookie's text (the old one goes out again, with a new life, where none can be made or
//! `clearance_refresh` is off); that the daemon hears of a cleared client once in 120 s for each address, host and port, and the log of the
//! same hit and address, and of a daemon that is away, once a minute; that the clearance and the daemon are asked about `panel:<cPanel's port>`,
//! the configuration's and never a header's; that the engine is told of a body nobody read (`body_unread`).
//!
//! `tests/panel_cfm.tsv` (the order) and `tests/panel_text.tsv` (the paths, a login's header, where the challenge leads back to) are what
//! the real `cfm_panel.lua` did in cfm-edge itself: `tests/panel_cfm.lua` makes them, and `tests/panel-conf.sh` looks that they are still so.

use crate::middle::{Act, Decision};

/// `PANEL_WAF_MODE`, `PANEL_FP_POLICY_MODE`, `PANEL_DECISION_MODE`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Mode {
    Off,
    /// what it would do is only logged
    Logonly,
    #[default]
    Enforce,
}

impl Mode {
    /// By nginx's environment, which wins, and the daemon's word. One that is none of the words is as if it were not there.
    pub fn of(environment: Option<&[u8]>, daemon: Option<&[u8]>) -> Mode {
        let read = |v: Option<&[u8]>| match v?.to_ascii_lowercase().as_slice() {
            b"0" | b"off" => Some(Mode::Off),
            b"1" | b"logonly" => Some(Mode::Logonly),
            b"2" | b"enforce" => Some(Mode::Enforce),
            _ => None,
        };
        read(environment).or_else(|| read(daemon)).unwrap_or_default()
    }
}

/// What the address is, for the order.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Path {
    /// the edge's own, which nobody asks from outside
    Internal,
    /// cPanel's API, single sign-on and transfers: nothing is looked at
    Own,
    /// `/healthz`, `/ping`, `/.well-known/`, the challenge's own
    Exempt,
    /// a page inside a session
    Session,
    /// where a person comes in
    Door,
    #[default]
    Other,
}

const INTERNAL: [&[u8]; 2] = [b"/__cfm_panel_decide", b"/__cfm_verify"];
const OWN: [&[u8]; 4] = [b"/session", b"/xfercpanel", b"/xfercpsess", b"/api"];
const OWN_BELOW: [&[u8]; 10] = [
    b"/json-api/", b"/execute/", b"/xml-api/", b"/cpanelwebcall", b"/openid_connect/", b"/session/", b"/api/", b"/acctxfer", b"/cgi/transfer", b"/cgi/live_tail_log",
];
/// Below `/cpsess<digits>/`.
const OWN_IN_SESSION: [&[u8]; 5] = [b"json-api", b"execute", b"xml-api", b"login", b"websocket"];
const DOOR: [&[u8]; 9] = [b"/", b"/login", b"/login/", b"/cpanel", b"/cpanel/", b"/whm", b"/whm/", b"/webmail", b"/webmail/"];

/// What is behind `/cpsess<digits>/`.
fn in_session(path: &[u8]) -> Option<&[u8]> {
    let rest = path.strip_prefix(b"/cpsess")?;
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 { None } else { rest[digits..].strip_prefix(b"/") }
}

fn own(path: &[u8]) -> bool {
    let called = |rest: Vec<u8>| {
        let n = rest.iter().take_while(|c| c.is_ascii_lowercase() || **c == b'-').count();
        rest.get(n) == Some(&b'/') && OWN_IN_SESSION.contains(&&rest[..n])
    };
    OWN.contains(&path) || OWN_BELOW.iter().any(|p| path.starts_with(p)) || in_session(&path.to_ascii_lowercase()).is_some_and(|r| called(r.to_vec()))
}

/// Is it a session's by the address as it was sent, too? cpsrvd gets that one, so a path that only its dot segments make a session's is none.
fn sent_in_session(sent: &[u8]) -> bool {
    let sent = sent.split(|&c| c == b'?').next().unwrap_or_default().to_ascii_lowercase();
    let (mut plain, mut i) = (Vec::with_capacity(sent.len() + 1), 0);
    while i < sent.len() {
        let (c, n) = match &sent[i..] {
            [b'%', b'2', b'e', ..] => (b'.', 3),
            [b'%', b'2', b'f', ..] | [b'%', b'5', b'c', ..] => (b'/', 3),
            [b'\\', ..] => (b'/', 1),
            [c, ..] => (*c, 1),
            [] => break,
        };
        plain.push(c);
        i += n;
    }
    in_session(&plain).is_some() && !plain.split(|&c| c == b'/').any(|s| s == b"." || s == b"..")
}

/// `uri` is the path as nginx reads it, `sent` the request's own line. `sessions`: cPanel's port, not DirectAdmin's (2222).
pub fn path(uri: &[u8], sent: &[u8], sessions: bool) -> Path {
    if INTERNAL.contains(&uri) {
        Path::Internal
    } else if own(uri) {
        Path::Own
    } else if matches!(uri, b"/healthz" | b"/ping" | b"/__cfm_challenge") || uri.starts_with(b"/__cfm_challenge/") || uri.starts_with(b"/.well-known/") {
        Path::Exempt
    } else if sessions && in_session(uri).is_some() && sent_in_session(sent) {
        Path::Session
    } else if DOOR.contains(&uri) {
        Path::Door
    } else {
        Path::Other
    }
}

/// Can a `Basic` login in this `Authorization` be read? One that cannot is refused before anything else.
pub fn login_reads(authorization: &[u8]) -> bool {
    let space = |c: &u8| matches!(c, b' ' | 9..=13);
    let [b'B' | b'b', b'a', b's', b'i', b'c', rest @ ..] = authorization else { return true };
    let n = rest.iter().take_while(|c| space(c)).count();
    if n == 0 || rest.len() == 1 {
        return true;
    }
    let text = rest[n..].split(|&c| c == b'=').next().unwrap_or_default();
    if n == rest.len() || text.len() % 4 == 1 {
        return false; // (nothing but blanks)
    }
    let (mut held, mut bits, mut out) = (0u32, 0, 0);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return false,
        };
        held = held << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out += 1;
            if matches!((held >> bits) as u8, 0 | b'\r' | b'\n') {
                return false;
            }
        }
    }
    out <= 4096
}

/// Does it say that it is a browser? Who does not never gets the challenge: a program cannot solve one. `agent` is `$http_user_agent`, with
/// every line of that header in it: by the first alone one could say that it is a program, and cPanel gets another.
pub fn browser(agent: &[u8]) -> bool {
    let a = agent.to_ascii_lowercase();
    [&b"mozilla"[..], b"chrome", b"safari", b"firefox", b"edg"].iter().any(|w| has(&a, w))
}

fn has(text: &[u8], word: &[u8]) -> bool {
    text.windows(word.len()).any(|w| w == word)
}

// ── the way to the challenge and back ──

/// As `ngx.unescape_uri` and the reader of the arguments do it: `+` is a blank, and a `%` without two digits stays.
fn unescape(s: &[u8]) -> Vec<u8> {
    let hex = |c: Option<&u8>| (*c? as char).to_digit(16).map(|d| d as u8);
    let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
    while i < s.len() {
        let (c, n) = match (s[i], hex(s.get(i + 1)), hex(s.get(i + 2))) {
            (b'%', Some(a), Some(b)) => (a << 4 | b, 3),
            (b'+', ..) => (b' ', 1),
            (c, ..) => (c, 1),
        };
        out.push(c);
        i += n;
    }
    out
}

/// An address of the edge's own, which a visitor is never led back to.
fn ours(c: &[u8]) -> bool {
    if has(c, b"/__cfm_panel_decide") {
        return true;
    }
    let c = trim(c);
    let pages: [&[u8]; 2] = [b"/__cfm_challenge", b"/__cfm_verify"];
    let below = |p: &[u8], ends: &[u8]| pages.iter().find_map(|w| p.strip_prefix(*w)).is_some_and(|r| r.first().is_none_or(|c| ends.contains(c)));
    if below(c, b"?/") {
        return true;
    }
    // A whole address counts only where a `?` ends it: what the Lua's pattern says, if not what it means. It is no way back either way;
    // but where there are several, one that counts is passed over for the next, and one that does not is the end of it.
    let Some(r) = c.strip_prefix(b"http") else { return false };
    let Some(r) = r.strip_prefix(b"s").unwrap_or(r).strip_prefix(b"://") else { return false };
    let Some(at) = r.iter().position(|&c| c == b'/').filter(|&at| at > 0) else { return false };
    pages.iter().find_map(|w| r[at..].strip_prefix(*w)).is_some_and(|r| r.len() > 1 && b"/?#".contains(&r[0]) && r.ends_with(b"?"))
}

fn trim(c: &[u8]) -> &[u8] {
    let space = |c: &u8| matches!(c, b' ' | 9..=13);
    let c = &c[c.iter().take_while(|c| space(c)).count()..];
    &c[..c.len() - c.iter().rev().take_while(|c| space(c)).count()]
}

/// Read up to six times over: who wraps an address of ours that often does not get it through.
fn read(raw: &[u8]) -> Vec<u8> {
    let mut c = raw.to_vec();
    for _ in 0..6 {
        let again = unescape(&c);
        if again == c {
            break;
        }
        c = again;
    }
    if ours(&c) { b"/".to_vec() } else { c }
}

/// An address on this port, without a `next` of its own.
fn back(raw: &[u8]) -> Vec<u8> {
    let c = read(raw);
    if !c.starts_with(b"/") {
        return b"/".to_vec();
    }
    let Some(at) = c.iter().position(|&b| b == b'?').filter(|&at| at + 1 < c.len()) else { return c };
    let key = |pair: &[u8]| unescape(pair.split(|&b| b == b'=').next().unwrap_or_default());
    let kept: Vec<&[u8]> = c[at + 1..].split(|&b| b == b'&').filter(|p| !p.is_empty() && key(p) != b"next").collect();
    if kept.is_empty() { c[..at].to_vec() } else { [&c[..=at], &kept.join(&b"&"[..])].concat() }
}

/// Where the challenge is, and where it leads back to. `sent` is the request's own line, `args` the arguments as nginx has them.
///
/// It begins with a `/`, but so does `//evil.example`: what keeps a visitor from being led there is the daemon, which looks at the `next`
/// of the challenge that was solved (CFM's `isSameOriginPath`). It is good for nothing but that.
pub fn challenge(sent: &[u8], args: &[u8]) -> Vec<u8> {
    let mut to = args
        .split(|&c| c == b'&')
        .map(|p| p.iter().position(|&c| c == b'=').map_or((unescape(p), vec![]), |at| (unescape(&p[..at]), unescape(&p[at + 1..]))))
        .filter(|(k, _)| !k.is_empty())
        .take(100)
        .filter(|(k, v)| k == b"next" && !v.is_empty() && !ours(v))
        .map(|(_, v)| back(&v))
        .find(|to| !ours(to))
        .unwrap_or_else(|| b"/".to_vec());
    if to == b"/" {
        to = back(&back(sent));
    }
    let mut out = b"/__cfm_challenge?next=".to_vec();
    for c in read(&to) {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'!' | b'*' | b'\'' | b'(' | b')' => out.push(c),
            c => out.extend([b'%', b"0123456789ABCDEF"[usize::from(c >> 4)], b"0123456789ABCDEF"[usize::from(c & 15)]]),
        }
    }
    out
}

// ── the order ──

/// The WAF's answer, with the body unread.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Waf {
    /// nothing hit, or it gave no answer
    Nothing,
    /// one that is only logged here, a challenge among them: it would come again after it is solved
    Hit,
    Block,
    /// more header lines than are read, where the node refuses that (`max_header_lines_mode`), and no rule that blocks: whatever else the
    /// WAF says, or if it gives no answer. It is a block like a rule's, by the name [`HEADER_LINES`]
    Headers,
}

pub const HEADER_LINES: &str = "WAF_HEADER_LINES";

/// The policy on the connection's fingerprint.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Policy {
    /// none, or it could not be looked up
    None,
    /// any of the challenges: only logged here
    Challenge,
    Deny,
}

/// The clearance of this port.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Clearance {
    Good,
    /// there is none, or it is not good: why (`missing`, `bad_sig`, `expired`, `ip_mismatch`, `host_mismatch`, `scope_mismatch`)
    None(&'static str),
    /// none can be told (`missing_clearance_secret`). Nobody is sent to a challenge that cannot be passed
    Cannot(&'static str),
}

impl Clearance {
    /// `X-CFM-Panel-Clearance`.
    pub fn word(self) -> &'static str {
        match self {
            Clearance::Good => "clearance_valid",
            Clearance::None(why) | Clearance::Cannot(why) => why,
        }
    }
}

/// What became of the question to the daemon.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Said {
    Decision(Decision),
    /// a whole answer that is an error's (not 200), or a 200 that is no JSON: the daemon is there
    Nonsense,
    /// everything else: nobody there, too late, cut in the middle or no HTTP, no token to ask with, not asked for it is being left alone
    Away,
}

/// What is known so far. `None`: it was not asked yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct Known {
    pub path: Path,
    /// [`login_reads`] said no
    pub bad_login: bool,
    pub browser: bool,
    pub waf_mode: Mode,
    pub policy_mode: Mode,
    pub decision_mode: Mode,
    /// client policies are off (`FP_POLICY = 0`). Where the daemon says nothing they are on
    pub no_policies: bool,
    /// the node's own address, or one of `IGNORE_NETS`. None: the lists that say so are not there
    pub alone: Option<bool>,
    /// an address that tests the WAF, which no armed deny has
    pub test: bool,
    /// the node's WAF is off
    pub no_waf: bool,
    pub waf: Option<Waf>,
    pub policy: Option<Policy>,
    pub clearance: Option<Clearance>,
    /// an armed deny has this client. Only for certain, and only where such a list is to act (`EDGE_CLIENT_DENY`): in any doubt `false`, and the
    /// daemon's decision says it
    pub denied: Option<bool>,
    pub said: Option<Said>,
    /// the challenge's page did not come, these 30 s
    pub page_gone: Option<bool>,
    /// the daemon is being left alone, for it did not answer (whoever asks it: also what the sites' requests found)
    pub left_alone: Option<bool>,
    /// this browser solved this port's challenge a short while ago: it has no good cookie, and another challenge would give it none either
    pub solved: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ask {
    Waf,
    Policy,
    Clearance,
    Denied,
    Decision,
    PageGone,
    LeftAlone,
    Solved,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Where {
    /// cpsrvd
    Panel,
    /// 307, to what [`challenge`] says
    Challenge,
    /// 403
    Refused,
    /// 404
    Nowhere,
}

impl Where {
    /// `Cache-Control`. It is this client's alone, and something may stand in front (Cloudflare takes 2083, 2087 and 2096 too).
    pub fn cache(self) -> Option<&'static str> {
        match self {
            Where::Challenge => Some("no-store"),
            Where::Refused => Some("private, no-store"),
            Where::Panel | Where::Nowhere => None,
        }
    }
}

/// What ended it, in the order of [`WHY`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Why {
    BadLogin,
    Internal,
    Own,
    Exempt,
    Waf,
    Policy,
    /// the daemon's word, or an armed deny that cfm-edge knows of itself
    Decision,
    Cleared,
    /// [`Clearance::Cannot`]
    NoSecret,
    /// a browser that would have met the challenge, whose page is the daemon's: to be logged, and an alarm
    DaemonAway,
    Challenge,
    /// at the front door, and no browser
    Program,
    /// nothing above was for it
    Rest,
    /// it solved the challenge and came back without a good cookie: to be logged
    Solved,
}

/// Their names, for the counts.
pub const WHY: [&str; 14] =
    ["bad_login", "internal", "own", "exempt", "waf", "policy", "decision", "cleared", "no_secret", "daemon_away", "challenge", "program", "rest", "solved"];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct End {
    pub to: Where,
    pub why: Why,
    /// `$cfm_upstream`; empty: what the listener has
    pub up: &'static str,
    /// it came as far as the front door: `X-CFM-Panel-Scope: panel:<port>`, and [`Clearance::word`] as `X-CFM-Panel-Clearance`
    pub door: bool,
    /// `X-CFM-Action`; empty: none
    pub action: &'static str,
    /// the cookie is made anew
    pub refresh: bool,
    /// and the daemon hears that the client is there
    pub touch: bool,
}

#[derive(Debug, PartialEq)]
pub enum Next {
    Ask(Ask),
    End(End),
}

pub fn next(k: &Known) -> Next {
    match end(k) {
        Ok(e) => Next::End(e),
        Err(a) => Next::Ask(a),
    }
}

fn end(k: &Known) -> Result<End, Ask> {
    let to = |to, why| End { to, why, up: if to == Where::Panel { "cfm_panel_origin" } else { "" }, door: false, action: "", refresh: false, touch: false };
    if k.bad_login {
        return Ok(to(Where::Refused, Why::BadLogin));
    }
    match k.path {
        Path::Internal => return Ok(to(Where::Nowhere, Why::Internal)),
        Path::Own => return Ok(End { up: "cfm_panel_passthrough", ..to(Where::Panel, Why::Own) }),
        Path::Exempt => return Ok(to(Where::Panel, Why::Exempt)),
        Path::Session | Path::Door | Path::Other => {}
    }

    let looked_at = k.alone != Some(true);
    if k.waf_mode != Mode::Off && !k.no_waf && looked_at && k.path != Path::Session && matches!(k.waf.ok_or(Ask::Waf)?, Waf::Block | Waf::Headers) && k.waf_mode == Mode::Enforce {
        return Ok(to(Where::Refused, Why::Waf));
    }
    if k.policy_mode != Mode::Off && !k.no_policies && looked_at && k.policy.ok_or(Ask::Policy)? == Policy::Deny && k.policy_mode == Mode::Enforce {
        return Ok(to(Where::Refused, Why::Policy));
    }
    if k.path != Path::Door {
        return Ok(to(Where::Panel, Why::Rest));
    }

    let at_door = |t, why| End { door: true, ..to(t, why) };
    let clearance = k.clearance.ok_or(Ask::Clearance)?;
    let mut answered = None;
    if k.decision_mode != Mode::Off {
        let enforce = k.decision_mode == Mode::Enforce;
        // in any doubt the daemon says it
        if enforce && !k.no_policies && !k.test && k.alone == Some(false) && k.denied.ok_or(Ask::Denied)? {
            return Ok(End { up: "cfm_block_policy", ..at_door(Where::Refused, Why::Decision) });
        }
        answered = match k.said.ok_or(Ask::Decision)? {
            Said::Decision(d) if enforce && blocks(&d) => {
                let up = if d.policy && d.ip == Act::Block && d.vhost != Act::Block { "cfm_block_policy" } else { "" };
                return Ok(End { up, ..at_door(Where::Refused, Why::Decision) });
            }
            Said::Decision(_) => None,
            Said::Nonsense => Some(true),
            Said::Away => Some(false),
        };
    }

    if clearance == Clearance::Good {
        return Ok(End { refresh: true, touch: k.decision_mode != Mode::Off, ..at_door(Where::Panel, Why::Cleared) });
    }
    if matches!(clearance, Clearance::Cannot(_)) {
        return Ok(End { action: "bypass_validator_degraded", ..at_door(Where::Panel, Why::NoSecret) });
    }
    if !k.browser {
        return Ok(at_door(Where::Panel, Why::Program));
    }
    // Only what is known of the node opens the door, never one visitor's failed page.
    let away = answered == Some(false) || k.page_gone.ok_or(Ask::PageGone)? || (answered.is_none() && k.left_alone.ok_or(Ask::LeftAlone)?);
    if away {
        return Ok(at_door(Where::Panel, Why::DaemonAway));
    }
    Ok(if k.solved.ok_or(Ask::Solved)? { at_door(Where::Panel, Why::Solved) } else { at_door(Where::Challenge, Why::Challenge) })
}

fn blocks(d: &Decision) -> bool {
    [d.ip, d.vhost, d.rule].contains(&Act::Block)
}

// ── next to a live `cfm_panel.lua` ──

/// What the Lua learnt by asking, as it says it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Learnt {
    pub said: Option<Said>,
    /// does it take the daemon for away? It looks only for a browser that would meet the challenge
    pub away: Option<bool>,
    /// and whether the browser solved one before; asked last
    pub solved: Option<bool>,
}

/// What a request's end shows of what the Lua did. Empty: no such header.
#[derive(Clone, Copy, Debug, Default)]
pub struct Did<'a> {
    pub status: u16,
    /// `$cfm_upstream`
    pub up: &'a [u8],
    /// `X-CFM-Panel-Scope`, `X-CFM-Panel-Clearance`, `X-CFM-Action`, `Cache-Control`, `Location`
    pub scope: &'a [u8],
    pub clearance: &'a [u8],
    pub action: &'a [u8],
    pub cache: &'a [u8],
    pub location: &'a [u8],
    /// this port's clearance is set anew
    pub cookie: bool,
}

/// The end that cfm-edge would have come to, with what the Lua learnt. An error: something that is needed for it and that the Lua never asked.
pub fn end_with(k: &Known, l: &Learnt) -> Result<End, Ask> {
    let mut k = *k;
    loop {
        match next(&k) {
            Next::End(e) => return Ok(e),
            Next::Ask(Ask::Decision) if l.said.is_some() => k.said = l.said,
            // (one word for the two of them: whatever it has it from)
            Next::Ask(Ask::PageGone | Ask::LeftAlone) if l.away.is_some() => (k.page_gone, k.left_alone) = (l.away, l.away),
            Next::Ask(Ask::Solved) if l.solved.is_some() => k.solved = l.solved,
            Next::Ask(a) => return Err(a),
        }
    }
}

/// What the two do not have in common: words for the log, with nothing in them that a client sent. `scope` and `to` are the port's and [`challenge`]'s.
pub fn differ(e: &End, k: &Known, d: &Did, scope: &[u8], to: &[u8]) -> Vec<&'static str> {
    const UP: [&[u8]; 3] = [b"cfm_panel_origin", b"cfm_panel_passthrough", b"cfm_block_policy"];
    let was = match d.status {
        _ if UP[..2].contains(&d.up) => Some(Where::Panel),
        307 => Some(Where::Challenge),
        403 => Some(Where::Refused),
        404 => Some(Where::Nowhere),
        _ => None,
    };
    if was != Some(e.to) {
        return vec!["end"];
    }
    let door = if e.door { (scope, k.clearance.map_or("", Clearance::word).as_bytes()) } else { Default::default() };
    [
        ("upstream", if e.up.is_empty() { !UP.contains(&d.up) } else { e.up.as_bytes() == d.up }),
        ("door", (d.scope, d.clearance) == door),
        ("action", d.action == e.action.as_bytes()),
        ("cookie", d.cookie == e.refresh),
        // (what cPanel itself says there is its own)
        ("cache", e.to.cache().is_none_or(|c| d.cache == c.as_bytes())),
        ("location", e.to != Where::Challenge || d.location == to),
    ]
    .into_iter()
    .filter(|(_, same)| !same)
    .map(|(name, _)| name)
    .collect()
}

// ── the log's lines; CFM's `waf_fp_hunt` reads the WAF's and the decision's by their words ──

/// What a client sent, in a line of the log: one line, whatever is in it.
fn clean(v: &[u8], out: &mut Vec<u8>) {
    for &c in v {
        if c < b' ' || c == 127 { out.extend(format!("\\x{c:02X}").bytes()) } else { out.push(c) }
    }
}

/// The longest path in a line: there has to be room for what is behind it, in nginx's 2,048 bytes.
const PATH_MOST: usize = 512;

/// A path: in a field of its own whatever is in it, for who reads the line takes it apart at its blanks.
fn path_of(uri: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(uri.len());
    clean(uri, &mut o);
    let mut o = o.split(|&c| c == b' ').collect::<Vec<_>>().join(&b"\\x20"[..]);
    if o.len() > PATH_MOST {
        o.truncate(PATH_MOST);
        o.extend(b"...");
    }
    o
}

fn line(start: &str, fields: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = start.as_bytes().to_vec();
    for (name, v) in fields {
        out.extend([b" ", name.as_bytes(), b"="].concat());
        if *name == "uri" { out.extend(path_of(v)) } else { clean(v, &mut out) }
    }
    out
}

/// Who asks for what, as the lines have it. `scope` is `panel:<port>`, `uri` the path as nginx reads it.
#[derive(Clone, Copy, Debug)]
pub struct Asks<'a> {
    pub scope: &'a [u8],
    pub ip: &'a [u8],
    pub host: &'a [u8],
    pub uri: &'a [u8],
    pub method: &'a [u8],
    /// None: it sent no such header (an empty one is another thing)
    pub agent: Option<&'a [u8]>,
}

/// Of a hit. `tier` is the rule's own word for what it does, `id` its number (none for [`HEADER_LINES`]).
pub fn waf_line(mode: Mode, tier: &str, reason: &[u8], id: Option<u32>, a: &Asks) -> Vec<u8> {
    let does = if mode == Mode::Enforce && tier == "block" { "enforce=" } else { "logonly=would_" };
    let id = id.map_or("-".into(), |id| id.to_string());
    let fields = [("scope", a.scope), ("ip", a.ip), ("host", a.host), ("uri", a.uri), ("method", a.method), ("reason", reason), ("rule_id", id.as_bytes()), ("ua", a.agent.unwrap_or(b"-"))];
    line(&format!("[cfm_panel_waf] {does}{tier}"), &fields)
}

/// Of a fingerprint's policy. `does` is the policy's word, `id` the fingerprint's. At `notice` for a challenge, which is only watched here.
pub fn policy_line(mode: Mode, does: &str, id: &[u8], a: &Asks) -> Vec<u8> {
    let fields = [("fpid", id), ("ip", a.ip), ("host", a.host), ("uri", a.uri)];
    match (mode, does) {
        (Mode::Enforce, "deny") => line("[cfm_panel_fppolicy] enforce=deny", &fields),
        (_, "deny") => line("[cfm_panel_fppolicy] logonly=would_deny", &fields),
        _ => line(&format!("[cfm_panel_fppolicy] observe={does}"), &fields[..3]),
    }
}

/// The daemon's own words, as it sent them: what `Act` leaves out is here (a rule that only observes, one that allows, `shed`). An action of the
/// address or the site that it does not name is `allow`.
#[derive(Clone, Copy, Debug)]
pub struct Words<'a> {
    pub ip: &'a [u8],
    pub vhost: &'a [u8],
    /// None: it named no rule's action
    pub rule: Option<&'a [u8]>,
    /// it came from a copy and was not asked for just now
    pub kept: bool,
}

/// Of a decision that is not plainly to let it pass. None: nothing to log.
pub fn decision_line(mode: Mode, w: &Words, a: &Asks) -> Option<Vec<u8>> {
    if w.ip == b"allow" && w.vhost == b"allow" && w.rule.is_none() {
        return None;
    }
    let blocks = mode == Mode::Enforce && [w.ip, w.vhost, w.rule.unwrap_or_default()].contains(&&b"block"[..]);
    let fields = [
        ("scope", a.scope),
        ("ip", a.ip),
        ("host", a.host),
        ("uri", a.uri),
        ("ip_action", w.ip),
        ("vhost_action", w.vhost),
        ("rule_action", w.rule.unwrap_or(b"-")),
        ("cached", if w.kept { b"1" } else { b"0" }),
    ];
    Some(line(if blocks { "[cfm_panel_decision] enforce=block" } else { "[cfm_panel_decision] logonly=would_enforce" }, &fields))
}

/// Of an armed deny that cfm-edge found itself ([`Ask::Denied`]).
pub fn denied_line(a: &Asks) -> Vec<u8> {
    let words = Words { ip: b"block", vhost: b"allow", rule: None, kept: false };
    let mut l = decision_line(Mode::Enforce, &words, a).unwrap_or_default();
    l.extend(b" policy_deny=edge");
    l
}
