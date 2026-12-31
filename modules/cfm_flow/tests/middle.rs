//! `middle.rs` next to what CFM's real `cfm.lua` did (`middle_cfm.tsv`, made by `middle_cfm.lua`): what is asked, in which order, what the
//! daemon is told, and the end.

use cfm_flow::middle::{Act, Ask, Decision, End, Hit, Known, Name, Next, Waf, WafAct, Where, next};

/// Our line for what is so.
fn ours(so: &str) -> String {
    let f: Vec<&str> = so.split(' ').collect();
    let [panel, clear, back, forced, floor, policies, waf, conv, identity, burst, crawl, spared, infected, denied, ip, vhost, rule, policy, fresh, kept, wait, closed, own] = f[..] else {
        panic!("{so}")
    };
    let yes = |s: &str| s == "1";
    let act = |s: &str| match s {
        "a" => Act::Allow,
        "t" => Act::Throttle,
        "c" => Act::Challenge,
        _ => Act::Block,
    };
    let hit = |act| Waf::Hit(Hit { act, converted: yes(conv), identity: yes(identity), burst: yes(burst), crawl: yes(crawl), own: yes(own) });
    let waf = match waf {
        "off" => Waf::Off,
        "excluded" => Waf::Excluded,
        "headers" => Waf::Headers,
        "clean" => Waf::Clean,
        "waf_no_verdict" => Waf::Unread,
        "waf_error" => Waf::Failed,
        "logonly" => hit(WafAct::Logonly),
        "block" => hit(WafAct::Block),
        "challenge" => hit(WafAct::Challenge),
        w => panic!("{w}"),
    };
    let mut k = Known {
        panel_api: yes(panel),
        cleared: clear == "y",
        revoked: clear == "r",
        back: yes(back),
        forced: yes(forced),
        floor: yes(floor),
        policies: yes(policies),
        closed: yes(closed),
        ..Default::default()
    };
    let mut asked = String::new();
    let end: End = loop {
        match next(&k) {
            Next::End(e) => break e,
            Next::Ask(a) => {
                let c = match a {
                    Ask::Waf => {
                        k.waf = Some(waf);
                        // (it is not asked at all then)
                        if matches!(waf, Waf::Off | Waf::Excluded | Waf::Headers) { "" } else { "W" }
                    }
                    Ask::Spared => {
                        k.spared = Some(yes(spared));
                        "L"
                    }
                    Ask::Scan => {
                        k.infected = Some(yes(infected));
                        "S"
                    }
                    Ask::Denied => {
                        k.denied = Some(denied != "n");
                        "D"
                    }
                    Ask::Decision => {
                        k.decision = Some(Decision { ip: act(ip), vhost: act(vhost), rule: act(rule), policy: yes(policy), not_revoked: yes(fresh) });
                        "Q"
                    }
                    Ask::Keep => {
                        k.kept = Some(yes(kept));
                        // (cfm.lua sees by itself that a GET is nothing to keep)
                        if yes(kept) { "K" } else { "" }
                    }
                    Ask::Wait => {
                        k.wait = Some(if yes(wait) { 5 } else { 0 });
                        "T"
                    }
                };
                asked.push_str(c);
                assert!(asked.len() < 20, "{so}: asks for ever: {asked}");
            }
        }
    };
    let mut told = String::new();
    if end.observe {
        told.push(match end.name {
            Name::Head => 'o',
            Name::Burst => 'O',
            Name::Back => 'R',
        });
    }
    if end.push {
        told.push(if end.name == Name::Burst { 'P' } else { 'p' });
    }
    if end.not_revoked {
        told.push('v');
    }
    if end.refresh {
        told.push('t');
    }
    let to = match end.to {
        Where::Site { page: true } => "page".into(),
        Where::Site { page: false } => "site".into(),
        Where::Challenge => "challenge".into(),
        Where::Kept => "kept".into(),
        Where::WithoutCart => "cart".into(),
        Where::Refused(c) => c.to_string(),
    };
    let or = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
    format!("{} {} {to} {} {}", or(&asked), sorted(&told), or(end.action), end.up)
}

/// The order in which the daemon is told is nobody's to notice.
fn sorted(told: &str) -> String {
    let mut c: Vec<char> = told.chars().collect();
    c.sort_unstable();
    if c.is_empty() { "-".into() } else { c.into_iter().collect() }
}

#[test]
fn as_cfm_lua() {
    // MIDDLE=<file>: another, longer one
    let file = std::env::var("MIDDLE").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/middle_cfm.tsv").into());
    let all = std::fs::read_to_string(file).unwrap();
    let (mut n, mut bad) = (0, 0);
    for l in all.lines() {
        let (so, theirs) = l.split_once('\t').unwrap();
        let t: Vec<&str> = theirs.split(' ').collect();
        let theirs = format!("{} {} {}", t[0], if t[1] == "-" { "-".into() } else { sorted(t[1]) }, t[2..].join(" "));
        let ours = ours(so);
        n += 1;
        if ours != theirs {
            bad += 1;
            if bad <= 15 {
                eprintln!("{so}\n    cfm.lua  {theirs}\n    here     {ours}");
            }
        }
    }
    assert!(n >= 3000, "{n}");
    assert_eq!(bad, 0, "of {n}");
}
