//! `middle.rs` next to what CFM's real `cfm.lua` did (`middle_cfm.tsv`, made by `middle_cfm.lua`): what is asked, in which order, what the
//! daemon is told, and the end.

use cfm_flow::middle::{self, Act, Ask, Decision, End, Held, Hit, Known, Name, Next, Waf, WafAct, Where, next};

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
        let f: Vec<&str> = l.split('\t').collect();
        let [so, theirs, learnt] = f[..] else { panic!("{l}") };
        let t: Vec<&str> = theirs.split(' ').collect();
        let theirs = format!("{} {} {}", t[0], if t[1] == "-" { "-".into() } else { sorted(t[1]) }, t[2..].join(" "));
        let ours = ours(so);
        n += 1;
        // the same by what cfm.lua left in $cfm_middle (step 5.3)
        let [.., to, action, up] = t[..] else { panic!("{l}") };
        let (action, up) = (if action == "-" { "" } else { action }, if to == "page" { "cfm_apache_micro" } else { up });
        // (cfm.lua takes it back where it failed)
        let held = match middle::learnt(learnt.as_bytes()) {
            None if learnt.is_empty() && to == "500" => Held::Same,
            l => l.expect(learnt).hold(action.as_bytes(), up.as_bytes(), to.parse().unwrap_or(200)),
        };
        if held != Held::Same {
            bad += 1;
            if bad <= 15 {
                eprintln!("{so}\n    {learnt}\n    {theirs}: {held:?}");
            }
        }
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

/// A fault of ours lets a request pass that nobody had decided on, and no other.
#[test]
fn what_a_fault_cannot_undo() {
    let hit = Hit { act: WafAct::Block, converted: false, identity: false, burst: false, crawl: false, own: false };
    let of = |waf, more: fn(&mut Known)| {
        let mut k = Known { waf, infected: Some(false), kept: Some(false), policies: true, ..Known::default() };
        more(&mut k);
        middle::refused(&k).map(|e| (e.to, e.action, e.up))
    };
    let some = |action, up| Some((Where::Refused(403), action, up));
    assert_eq!(of(Some(Waf::Hit(hit)), |_| ()), some("block", "cfm_block"));
    assert_eq!(of(Some(Waf::Hit(Hit { own: true, ..hit })), |_| ()), some("block", "cfm_block_rule"));
    assert_eq!(of(Some(Waf::Hit(Hit { converted: true, ..hit })), |k| k.cleared = true), some("block_pc", "cfm_block"));
    let capped = Hit { act: WafAct::Logonly, converted: true, burst: true, ..hit };
    assert_eq!(of(Some(Waf::Hit(capped)), |k| k.cleared = true), some("login_capped_pc", "cfm_block"));
    assert_eq!(of(Some(Waf::Clean), |k| k.denied = Some(true)), some("block", "cfm_block_policy"));
    // not known yet, or no refusal
    assert_eq!(of(None, |_| ()), None);
    assert_eq!(of(Some(Waf::Clean), |k| k.denied = Some(false)), None);
    assert_eq!(of(Some(Waf::Hit(Hit { act: WafAct::Challenge, ..hit })), |_| ()), None);
    assert_eq!(of(Some(Waf::Hit(Hit { act: WafAct::Logonly, ..hit })), |k| k.cleared = true), None);
}

#[test]
fn what_is_not_the_same() {
    let hold = |l: &str, action: &str, up: &str, status| middle::learnt(l.as_bytes()).unwrap().hold(action.as_bytes(), up.as_bytes(), status);
    let all = "e C0 F0 f0 D0 p c=n w=cl s=0 d=0 q=aaa";
    assert_eq!(hold(all, "allow", "cfm_apache", 200), Held::Same);
    assert_eq!(hold(all, "allow", "cfm_apache_micro", 200), Held::Same);
    assert_eq!(hold(all, "allow", "cfm_challenge", 200), Held::End("allow", "cfm_apache"));
    assert_eq!(hold(all, "logonly", "cfm_apache", 200), Held::End("allow", "cfm_apache"));
    assert_eq!(hold(all, "", "cfm_apache", 200), Held::Same);
    assert_eq!(hold(all, "", "cfm_apache_micro", 412), Held::Same);
    assert_eq!(hold(all, "", "cfm_block", 200), Held::End("allow", "cfm_apache"));
    assert_eq!(hold(&all.replace("w=cl", "w=L"), "logonly", "cfm_apache_micro", 200), Held::End("logonly", "cfm_apache"));
    assert_eq!(hold(&all.replace("q=aaa", "q=aba"), "block", "cfm_block", 200), Held::End("block", "cfm_block"));
    assert_eq!(hold(&all.replace("C0", "C1"), "allow", "cfm_apache", 200), Held::Fact("cookie"));
    let back = "e C1 R1 F0 f0 D0 p c=r w=cl s=0 d=0 q=aaa";
    assert_eq!(hold(back, "allow", "cfm_apache", 200), Held::Same);
    assert_eq!(hold(&back.replace("R1", "R0"), "allow", "cfm_apache", 200), Held::Fact("revoked"));
    assert_eq!(hold("e C1 R1 F0 f0 D0 p c=y w=cl s=0 d=0", "allow_cookie", "cfm_apache", 200), Held::Fact("revoked"));
    assert_eq!(hold(&all.replace("D0", "D1"), "allow", "cfm_apache", 200), Held::Fact("deny"));
    assert_eq!(hold(&all.replace("D0", "D1 T"), "allow", "cfm_apache", 200), Held::Same);
    assert_eq!(hold("e C1 F0 f0 D0 p c=y w=cl s=0 d=1", "policy_deny", "cfm_block_policy", 403), Held::Same);
    assert_eq!(hold(&all.replace(" q=aaa", ""), "allow", "cfm_apache", 200), Held::Short(Ask::Decision));
    assert_eq!(hold("e C0 F0 f0 D0", "", "cfm_apache", 400), Held::Cut);
    assert_eq!(hold("e C0 F0 f0 D0", "allow", "cfm_apache", 200), Held::Short(Ask::Waf));
    for l in ["", "c=y", "e c=x", "e x=b", "e w=cl x=b", "e nonsense", "e q=aa", "e C2", "e  p"] {
        assert!(middle::learnt(l.as_bytes()).is_none(), "{l}");
    }
}
