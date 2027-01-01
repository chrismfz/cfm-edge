//! `panel.rs` next to what CFM's real `cfm_panel.lua` did inside cfm-edge (`panel_cfm.lua` made both files).

use cfm_flow::middle::{Act, Decision};
use cfm_flow::panel::{self, Ask, Clearance, End, Known, Mode, Next, Path, Policy, Said, Waf, Where, Why, next};

/// Our line for what is so.
fn ours(so: &str) -> String {
    let f: Vec<&str> = so.split(' ').collect();
    let [path, bad_login, browser, waf_mode, fp_mode, dec_mode, policies, alone, test, waf_on, waf, headers, fp, clear, secret, denied, ip, vhost, rule, by_policy, err, gone, breaker, ask_open, _] = f[..] else {
        panic!("{so}")
    };
    let yes = |s: &str| s == "1";
    let mode = |s: &str| Mode::of(None, Some(s.as_bytes()));
    let act = |s: &str| match s {
        "t" => Act::Throttle,
        "c" => Act::Challenge,
        "b" => Act::Block,
        _ => Act::Allow,
    };
    // more header lines than are read count as a block, where the node says so and no rule already blocks
    let tier = match (waf, headers) {
        (_, "block") => Some("block"),
        ("-" | "raises", _) => None,
        (w, _) => Some(w),
    };
    let decision = Decision { ip: act(ip), vhost: act(vhost), rule: act(rule), policy: yes(by_policy), not_revoked: false };
    let mut k = Known {
        path: match path {
            "internal" => Path::Internal,
            "own" => Path::Own,
            "exempt" => Path::Exempt,
            "session" => Path::Session,
            "door" => Path::Door,
            _ => Path::Other,
        },
        bad_login: yes(bad_login),
        browser: yes(browser),
        waf_mode: mode(waf_mode),
        policy_mode: mode(fp_mode),
        decision_mode: mode(dec_mode),
        policies: yes(policies),
        alone: match alone {
            "y" => Some(true),
            "n" => Some(false),
            _ => None,
        },
        test: yes(test),
        waf_on: yes(waf_on),
        ..Default::default()
    };
    let (mut asked, mut said) = (String::new(), String::new());
    let end: End = loop {
        let a = match next(&k) {
            Next::End(e) => break e,
            Next::Ask(a) => a,
        };
        asked.push_str(match a {
            Ask::Waf => {
                k.waf = Some(match tier {
                    None => Waf::Nothing,
                    Some("block") => Waf::Block,
                    Some(_) => Waf::Hit,
                });
                if let Some(t) = tier {
                    let (w, t) = panel::waf_word(k.waf_mode, t);
                    said += &format!("w:{w}{t};");
                }
                "W"
            }
            Ask::Policy => {
                k.policy = Some(match fp {
                    "deny" => Policy::Deny,
                    "challenge" | "challenge_v2" => Policy::Challenge,
                    _ => Policy::None,
                });
                if k.policy != Some(Policy::None) {
                    let (w, t) = panel::policy_word(k.policy_mode, fp);
                    said += &format!("f:{w}{t};");
                }
                "F"
            }
            Ask::Clearance => {
                k.clearance = Some(match (yes(secret), clear) {
                    (false, _) | (_, "crypto_unavailable") => Clearance::Cannot,
                    (_, "ok") => Clearance::Good,
                    _ => Clearance::None,
                });
                if yes(secret) { "C" } else { "" }
            }
            Ask::Denied => {
                k.denied = Some(yes(denied));
                if yes(denied) {
                    said += "d:enforce=block;";
                }
                "N"
            }
            Ask::Decision => {
                k.said = Some(match err {
                    "-" => Said::Decision(decision),
                    "decode_failed" => Said::Nonsense,
                    e if e.starts_with("http_") => Said::Nonsense,
                    _ => Said::Away,
                });
                if let (Some(Said::Decision(d)), Some(w)) = (k.said, panel::decision_word(k.decision_mode, &decision, rule == "o")) {
                    assert_eq!(d, decision);
                    said += &format!("d:{w};");
                }
                "Q"
            }
            Ask::PageGone => {
                k.page_gone = Some(yes(gone));
                "G"
            }
            Ask::LeftAlone => {
                k.left_alone = Some(yes(breaker) || yes(ask_open));
                "B"
            }
        });
        assert!(asked.len() < 10, "{so}: asks for ever: {asked}");
    };
    let or = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
    let (to, kept) = match end.to {
        Where::Panel => ("panel", "-"),
        Where::Challenge => ("307", "no-store"),
        Where::Refused => ("403", r"private,\x20no-store"),
        Where::Nowhere => ("404", "-"),
    };
    format!(
        "{} {} {} {to} {} {} {} {kept}",
        or(&asked),
        if end.touch { "t" } else { "-" },
        or(&said),
        or(end.up),
        if end.door { "door" } else { "-" },
        if end.refresh { "fresh" } else { "-" }
    )
}

fn file(name: &str) -> String {
    // PANEL=<folder>: others, longer ones
    let at = std::env::var("PANEL").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/tests").into());
    std::fs::read_to_string(format!("{at}/{name}")).unwrap()
}

#[test]
fn as_cfm_panel_lua() {
    let (mut n, mut bad) = (0, 0);
    for l in file("panel_cfm.tsv").lines() {
        let (so, theirs) = l.split_once('\t').unwrap();
        let ours = ours(so);
        n += 1;
        if ours != theirs {
            bad += 1;
            if bad <= 15 {
                eprintln!("{so}\n    cfm_panel.lua  {theirs}\n    here           {ours}");
            }
        }
    }
    assert!(n >= 3000, "{n}");
    assert_eq!(bad, 0, "of {n}");
}

/// A field of `panel_text.tsv`: `-` is nothing, `\xNN` a byte.
fn bytes(s: &str) -> Vec<u8> {
    let (s, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    if s == b"-" {
        return out;
    }
    while i < s.len() {
        if s[i] == b'\\' {
            out.push(u8::from_str_radix(std::str::from_utf8(&s[i + 2..i + 4]).unwrap(), 16).unwrap());
            i += 4;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

#[test]
fn texts_as_cfm_panel_lua() {
    let (mut n, mut bad) = ([0; 4], 0);
    for l in file("panel_text.tsv").lines() {
        let (input, theirs) = l.split_once('\t').unwrap();
        let f: Vec<&str> = input.split(' ').collect();
        let yes = |b| if b { b"yes".to_vec() } else { b"no".to_vec() };
        let (of, ours) = match f[..] {
            ["path", port, uri, sent] => (0, format!("{:?}", panel::path(&bytes(uri), &bytes(sent), port != "2222")).into_bytes()),
            ["login", v] => (1, yes(panel::login_reads(&bytes(v)))),
            ["agent", v] => (2, yes(panel::browser(&bytes(v)))),
            ["back", sent, args] => (3, panel::challenge(&bytes(sent), &bytes(args))),
            _ => panic!("{l}"),
        };
        n[of] += 1;
        if ours != bytes(theirs) {
            bad += 1;
            if bad <= 15 {
                eprintln!("{input}\n    cfm_panel.lua  {theirs}\n    here           {}", ours.escape_ascii());
            }
        }
    }
    assert!(n[0] > 1000 && n[1] > 500 && n[2] > 10 && n[3] > 2000, "{n:?}");
    assert_eq!(bad, 0, "of {n:?}");
}

#[test]
fn the_modes() {
    for (environment, daemon, is) in [
        (None, None, Mode::Enforce),
        (None, Some("logonly"), Mode::Logonly),
        (None, Some("OFF"), Mode::Off),
        (Some("0"), Some("enforce"), Mode::Off),
        (Some("1"), None, Mode::Logonly),
        (Some("2"), Some("off"), Mode::Enforce),
        (Some("no"), Some("logonly"), Mode::Logonly),
        (Some(""), Some("yes"), Mode::Enforce),
    ] {
        assert_eq!(Mode::of(environment.map(str::as_bytes), daemon.map(str::as_bytes)), is, "{environment:?} {daemon:?}");
    }
}

/// Nobody is locked out (NATIVE-PANEL.md): with nothing that answers, every request of a person or a program reaches cPanel.
#[test]
fn without_answers_cpanel_answers() {
    for path in [Path::Own, Path::Exempt, Path::Session, Path::Door, Path::Other] {
        for browser in [false, true] {
            for clearance in [Clearance::Good, Clearance::None, Clearance::Cannot] {
                let k = Known { path, browser, clearance: Some(clearance), waf: Some(Waf::Nothing), policy: Some(Policy::None), said: Some(Said::Away), denied: Some(false), policies: true, waf_on: true, ..Known::default() };
                let Next::End(e) = next(&k) else { panic!("{k:?}") };
                assert_eq!(e.to, Where::Panel, "{k:?}");
                assert_eq!(e.why == Why::DaemonAway, path == Path::Door && browser && clearance == Clearance::None, "{k:?}");
            }
        }
    }
}
