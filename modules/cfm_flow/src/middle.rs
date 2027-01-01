//! What becomes of a request after the first steps (NATIVE-FLOW.md, step 5): the clearance, the WAF's verdict, an armed deny, the
//! daemon's decision and the traffic rules, in the order of CFM's `cfm.lua` from its step 0d on. Without nginx: what is known goes in,
//! and out comes what has to be asked next, or the end.
//!
//! [`next`] begins at the front each time and is cheap, so the caller needs no state but [`Known`]: it asks, waits if it has to, writes the
//! answer there and calls again. Nothing is asked that the end does not need: a question to the daemon costs its visitor time, a scan
//! costs ClamAV, and keeping a form takes room.
//!
//! [`learnt`] and [`Learnt::hold`] are for the comparison with a live `cfm.lua` (step 5.3).
//!
//! `tests/middle_cfm.tsv` is what the real `cfm.lua` did with every combination (`tests/middle_cfm.lua` made it).

/// What a side says of a request. The strongest counts.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Act {
    #[default]
    Allow,
    Throttle,
    Challenge,
    Block,
}

/// The daemon's decision.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Decision {
    pub ip: Act,
    pub vhost: Act,
    /// (`observe`, which only logs, is no act: `Allow`, and that answer is not kept)
    pub rule: Act,
    /// the client's block is only an armed policy's, which has an end
    pub policy: bool,
    /// it was asked just now, and it says that no clearance of this client is taken back (any more)
    pub not_revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WafAct {
    Logonly,
    Block,
    /// any of the three
    Challenge,
}

/// The hit that heads the verdict, after what a clearance makes of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hit {
    pub act: WafAct,
    /// it was a challenge, and the client has solved one
    pub converted: bool,
    /// all that hit are about who sent it (337) or measure (531), not what it carries
    pub identity: bool,
    /// too many logins (501) are among the hits
    pub burst: bool,
    /// a crawler that puts things in a cart (530), and it came by itself: the page without that
    pub crawl: bool,
    /// it refuses on this site alone, for the operator said so: like a rule's block it counts for no ban
    pub own: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Waf {
    /// the node's WAF is off, or this is a crawler that a lockdown holds
    Off,
    /// it is off for this site or address
    Excluded,
    /// more header lines than are read, where that is refused
    Headers,
    Clean,
    /// it gave no verdict: the request passes, unread
    Unread,
    /// it failed: the same, unless the node is to be closed then
    Failed,
    Hit(Hit),
}

/// What is known so far. `None`: it was not asked yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct Known {
    /// cPanel's own API through its subdomain
    pub panel_api: bool,
    /// the client has solved a challenge for this host
    pub cleared: bool,
    /// it had, and the daemon took that back
    pub revoked: bool,
    /// the POST came back from a challenge (step 4)
    pub back: bool,
    /// the location wants a challenge of everybody
    pub forced: bool,
    /// what the first steps left: a fingerprint's policy wants a challenge
    pub floor: bool,
    /// `CFM_FAIL_OPEN=0`: where the WAF fails, the request ends
    pub closed: bool,
    /// client policies are on
    pub policies: bool,
    pub waf: Option<Waf>,
    /// this login is the one that its client solved the challenge for: one passes
    pub spared: Option<bool>,
    /// ClamAV found something, on a site whose visitors wait for it
    pub infected: Option<bool>,
    /// an armed deny has this client (for one that is cleared, by the daemon's word too)
    pub denied: Option<bool>,
    pub decision: Option<Decision>,
    /// the POST is kept for when its visitor has solved the challenge
    pub kept: Option<bool>,
    /// a rule's throttle: seconds to wait, 0 for none
    pub wait: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Ask {
    Waf,
    Spared,
    Scan,
    Denied,
    Decision,
    Keep,
    Wait,
}

/// Where it goes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Where {
    /// the site, or a page that is kept of it
    Site { page: bool },
    /// the challenge's own page
    Challenge,
    /// 303 to the challenge, with the token of what is kept
    Kept,
    /// 301 to the page without what would fill a cart
    WithoutCart,
    Refused(u16),
}

/// Which hit the daemon hears of.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Name {
    /// the one that heads the verdict
    Head,
    /// too many logins (501), wherever it was among them: it is what the request is refused for
    Burst,
    /// the one that heads it, for the reason `REPLAYED_POST_RECHALLENGED`
    Back,
}

/// The end.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct End {
    pub to: Where,
    /// `X-CFM-Action`; empty: none
    pub action: &'static str,
    /// `$cfm_upstream`, which the log has as `up=`. An infected upload, a throttle and too many headers have the site's, as `cfm.lua` left it
    pub up: &'static str,
    /// the daemon hears of the WAF's hit
    pub push: bool,
    /// and that this was refused for it
    pub observe: bool,
    /// under which name it hears that
    pub name: Name,
    /// the cookie is made anew, and the daemon hears that the client is there
    pub refresh: bool,
    /// the list of clearances that were taken back is behind
    pub not_revoked: bool,
}

pub enum Next {
    Ask(Ask),
    End(End),
}

/// Is it known already that this request is refused? What a fault of ours cannot undo.
pub fn refused(k: &Known) -> Option<End> {
    match next(k) {
        Next::End(e) if matches!(e.to, Where::Refused(403)) => Some(e),
        _ => None,
    }
}

const END: End = End { to: Where::Site { page: false }, action: "", up: "cfm_apache", push: false, observe: false, name: Name::Head, refresh: false, not_revoked: false };

pub fn next(k: &Known) -> Next {
    match end(k) {
        Ok(e) => Next::End(e),
        Err(a) => Next::Ask(a),
    }
}

fn end(k: &Known) -> Result<End, Ask> {
    let refused = |action, up| End { to: Where::Refused(403), action, up, ..END };
    if k.panel_api {
        return Ok(END);
    }

    let mut allow = None;
    // a page that is kept is for requests that the WAF has nothing to say about
    let mut page = true;
    let mut push = false;
    match k.waf.ok_or(Ask::Waf)? {
        Waf::Off | Waf::Excluded => {}
        Waf::Headers => return Ok(End { to: Where::Refused(431), ..END }),
        Waf::Failed if k.closed => return Ok(End { to: Where::Refused(500), ..END }),
        w @ (Waf::Clean | Waf::Unread | Waf::Failed) => {
            match w {
                Waf::Unread => (allow, page) = (Some("waf_no_verdict"), false),
                Waf::Failed => (allow, page) = (Some("waf_error"), false),
                _ => {}
            }
            if k.infected.ok_or(Ask::Scan)? {
                return Ok(refused("clam_block", "cfm_apache"));
            }
        }
        Waf::Hit(h) => {
            push = true;
            // what is refused anyway is not scanned
            let again = h.act == WafAct::Challenge && k.back;
            if h.act != WafAct::Block && !again && k.infected.ok_or(Ask::Scan)? {
                return Ok(refused("clam_block", "cfm_apache"));
            }
            match h.act {
                WafAct::Block => {
                    let action = if h.converted { "block_pc" } else { "block" };
                    let up = if h.own { "cfm_block_rule" } else { "cfm_block" };
                    return Ok(End { push, observe: !h.own, ..refused(action, up) });
                }
                WafAct::Challenge if again => {
                    return Ok(End { observe: true, name: Name::Back, ..refused("block_replayed", "cfm_block") });
                }
                WafAct::Challenge => return Ok(End { push, ..challenge(k)? }),
                WafAct::Logonly => {
                    if h.converted && h.burst && !(k.back && k.spared.ok_or(Ask::Spared)?) {
                        return Ok(End { push, observe: true, name: Name::Burst, ..refused("login_capped_pc", "cfm_block") });
                    }
                    if h.crawl {
                        return Ok(End { to: Where::WithoutCart, action: "cart_crawl_redirect", up: "cfm_redirect", push, ..END });
                    }
                    if h.converted || !h.identity {
                        (allow, page) = (Some(if h.converted { "logonly_pc" } else { "logonly" }), false);
                    }
                }
            }
        }
    }

    if k.cleared {
        if k.policies && k.denied.ok_or(Ask::Denied)? {
            return Ok(End { push, ..refused("policy_deny", "cfm_block_policy") });
        }
        return Ok(End { to: Where::Site { page }, action: allow.unwrap_or("allow_cookie"), push, refresh: true, ..END });
    }
    if k.forced {
        return Ok(End { to: Where::Challenge, action: "challenge_forced", up: "cfm_challenge", push, ..END });
    }
    if k.policies && k.denied.ok_or(Ask::Denied)? {
        return Ok(End { push, ..refused("block", "cfm_block_policy") });
    }
    let d = k.decision.ok_or(Ask::Decision)?;
    let over = End { push, not_revoked: k.revoked && d.not_revoked, ..END };
    let any = |a| d.ip == a || d.vhost == a || d.rule == a;
    if any(Act::Block) {
        let up = match (d.ip, d.vhost) {
            (ip, vhost) if ip != Act::Block && vhost != Act::Block => "cfm_block_rule",
            (_, vhost) if d.policy && vhost != Act::Block => "cfm_block_policy",
            _ => "cfm_block",
        };
        return Ok(End { to: Where::Refused(403), action: "block", up, ..over });
    }
    if any(Act::Challenge) || (k.policies && k.floor) {
        if k.back {
            return Ok(End { to: Where::Refused(403), action: "block_replayed", up: "cfm_block", ..over });
        }
        let c = challenge(k)?;
        return Ok(End { to: c.to, action: c.action, up: c.up, ..over });
    }
    if d.rule == Act::Throttle && k.wait.ok_or(Ask::Wait)? > 0 {
        return Ok(End { to: Where::Refused(429), action: "throttle", ..over });
    }
    Ok(End { to: Where::Site { page }, action: allow.unwrap_or("allow"), ..over })
}

fn challenge(k: &Known) -> Result<End, Ask> {
    Ok(if k.kept.ok_or(Ask::Keep)? {
        End { to: Where::Kept, action: "challenge_resume", up: "cfm_challenge_resume", ..END }
    } else {
        End { to: Where::Challenge, action: "challenge", up: "cfm_challenge", ..END }
    })
}

/// What two sides knew of a request (step 5.3): cfm-edge what needs no waiting, `cfm.lua` the rest, as it learnt it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Learnt {
    pub known: Known,
    /// cfm-edge's own: the cookie is good; an armed deny has this client
    cookie: Option<bool>,
    /// it was taken back
    back: Option<bool>,
    deny: Option<bool>,
    /// `cfm.lua` said what the clearance is worth: it came that far
    said: bool,
    /// a WAF test address, which no deny has
    test: bool,
}

/// `$cfm_middle`: words with blanks between. `e` first; cfm-edge's `C` (cookie), `R` (taken back; only with a good one), `F` (forced), `f` (floor), `D` (deny), each 0 or 1, a deny that it cannot tell not
/// there; then `cfm.lua`'s. None: it is none of these, or one that this does not know.
pub fn learnt(text: &[u8]) -> Option<Learnt> {
    let mut l = Learnt::default();
    let k = &mut l.known;
    let mut words = text.split(|&c| c == b' ');
    if words.next() != Some(b"e") {
        return None;
    }
    let yes = |c: u8| match c {
        b'0' => Some(false),
        b'1' => Some(true),
        _ => None,
    };
    let act = |c: u8| match c {
        b'a' => Some(Act::Allow),
        b't' => Some(Act::Throttle),
        b'c' => Some(Act::Challenge),
        b'b' => Some(Act::Block),
        _ => None,
    };
    for w in words {
        match *w {
            [b'C', v] => l.cookie = Some(yes(v)?),
            [b'R', v] => l.back = Some(yes(v)?),
            [b'F', v] => k.forced = yes(v)?,
            [b'f', v] => k.floor = yes(v)?,
            [b'D', v] => l.deny = Some(yes(v)?),
            [b'P'] => k.panel_api = true,
            [b'B'] => k.back = true,
            [b'p'] => k.policies = true,
            [b'z'] => k.closed = true,
            [b'T'] => l.test = true,
            [b'c', b'=', v @ (b'y' | b'n' | b'r')] => (k.cleared, k.revoked, l.said) = (v == b'y', v == b'r', true),
            [b'w', b'=', ref v @ ..] => {
                let hit = |act, c: &[u8]| Waf::Hit(Hit { act, converted: c == b"c", identity: false, burst: false, crawl: false, own: false });
                k.waf = Some(match v {
                    b"off" => Waf::Off,
                    b"ex" => Waf::Excluded,
                    b"hdr" => Waf::Headers,
                    b"cl" => Waf::Clean,
                    b"nv" => Waf::Unread,
                    b"er" => Waf::Failed,
                    [b'L', c @ ..] => hit(WafAct::Logonly, c),
                    [b'B', c @ ..] => hit(WafAct::Block, c),
                    [b'C', c @ ..] => hit(WafAct::Challenge, c),
                    _ => return None,
                });
            }
            [b'x', b'=', v] => {
                let Some(Waf::Hit(h)) = &mut k.waf else { return None };
                *(match v {
                    b'i' => &mut h.identity,
                    b'b' => &mut h.burst,
                    b'k' => &mut h.crawl,
                    b'o' => &mut h.own,
                    _ => return None,
                }) = true;
            }
            [b'l', b'=', v] => k.spared = Some(yes(v)?),
            [b's', b'=', v] => k.infected = Some(yes(v)?),
            [b'd', b'=', v] => k.denied = Some(yes(v)?),
            [b'k', b'=', v] => k.kept = Some(yes(v)?),
            // (how long is not said)
            [b't', b'=', v] => k.wait = Some(u32::from(yes(v)?)),
            [b'q', b'=', ip, vhost, rule, ref more @ ..] => {
                k.decision = Some(Decision {
                    ip: act(ip)?,
                    vhost: act(vhost)?,
                    rule: act(rule)?,
                    policy: more.contains(&b'p'),
                    not_revoked: more.contains(&b'f'),
                });
            }
            _ => return None,
        }
    }
    Some(l)
}

/// How the end that a request had is next to the one it would have had here.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Held {
    Same,
    /// something that cfm-edge found out itself is not what `cfm.lua` found: which
    Fact(&'static str),
    /// another end: this one
    End(&'static str, &'static str),
    /// it would have asked something that `cfm.lua` never learnt
    Short(Ask),
    /// `cfm.lua` came to no end: nginx ended the request inside it (a body that never came whole, a full disk)
    Cut,
}

impl Learnt {
    /// Has the client solved a challenge, as far as cfm-edge knows? None: it does not.
    pub fn cleared(&self) -> Option<bool> {
        if self.cookie? { Some(!self.back?) } else { Some(false) }
    }

    /// `action` and `up` are the request's (`X-CFM-Action`, `$cfm_upstream`), and so is `status`.
    pub fn hold(&self, action: &[u8], up: &[u8], status: u16) -> Held {
        let k = &self.known;
        if self.said && self.cookie.is_some_and(|c| c != (k.cleared || k.revoked)) {
            return Held::Fact("cookie");
        }
        // (for a second or two after the daemon ended it, cfm.lua goes by the daemon's word: rare)
        if self.said && (k.cleared || k.revoked) && self.back.is_some_and(|b| b != k.revoked) {
            return Held::Fact("revoked");
        }
        // for a client that is cleared the daemon may know more; a list that is only just there is no matter of the order
        if let (Some(ours), Some(theirs), false, true) = (self.deny, k.denied, self.test, k.policies) {
            if ours != theirs && (ours || !k.cleared) {
                return Held::Fact("deny");
            }
        }
        // every end of cfm.lua has an action, but for the few that `next` has none for either
        let e = match next(k) {
            Next::Ask(_) if action.is_empty() => return Held::Cut,
            Next::Ask(a) => return Held::Short(a),
            Next::End(e) => e,
        };
        // a page that is kept has the log's own word for it
        let to = up == e.up.as_bytes() || (up == b"cfm_apache_micro" && e.to == Where::Site { page: true });
        let code = match e.to {
            Where::Refused(c) => status == c,
            _ => true,
        };
        // (none at all: nginx took the headers off, for a 412, or a site's 103 before its answer)
        if to && code && (action.is_empty() || action == e.action.as_bytes()) { Held::Same } else { Held::End(e.action, e.up) }
    }
}
