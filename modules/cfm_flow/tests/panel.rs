//! `panel.rs` next to what CFM's real `cfm_panel.lua` did inside cfm-edge (`panel_cfm.lua` made both files).

use cfm_flow::middle::{Act, Decision};
use cfm_flow::panel::{self, Ask, Asks, Clearance, End, HEADER_LINES, Known, Mode, Next, Path, Policy, Said, Waf, Where, Why, Words, next};

/// Our line for what is so, and how the Lua's own name for that end begins.
fn ours(so: &str) -> (String, &'static str) {
    let f: Vec<&str> = so.split(' ').collect();
    let [path, bad_login, browser, waf_mode, fp_mode, dec_mode, policies, alone, test, waf_on, waf, headers, fp, clear, secret, denied, ip, vhost, rule, by_policy, err, gone, breaker, ask_open, _, port, waf_env, fp_env, dec_env, kept, refresh, mints, touched, logged, agent, solved] = f[..]
    else {
        panic!("{so}")
    };
    let yes = |s: &str| s == "1";
    let mode = |env: &str, s: &str| Mode::of((env != "-").then_some(env.as_bytes()), Some(s.as_bytes()));
    let word = |s: &str| match s {
        "t" => "throttle",
        "c" => "challenge",
        "b" => "block",
        "o" => "observe",
        "s" => "shed",
        _ => "allow",
    };
    let act = |s: &str| match s {
        "t" => Act::Throttle,
        "c" => Act::Challenge,
        "b" => Act::Block,
        _ => Act::Allow,
    };
    let decision = Decision { ip: act(ip), vhost: act(vhost), rule: act(rule), policy: yes(by_policy), not_revoked: false };
    let words = Words { ip: word(ip).as_bytes(), vhost: word(vhost).as_bytes(), rule: (rule != "a").then_some(word(rule).as_bytes()), kept: yes(kept) };
    let scope = format!("panel:{port}");
    let path = match path {
        "internal" => Path::Internal,
        "own" => Path::Own,
        "exempt" => Path::Exempt,
        "session" => Path::Session,
        "door" => Path::Door,
        _ => Path::Other,
    };
    let asks = Asks {
        scope: scope.as_bytes(),
        ip: b"192.0.2.1",
        host: b"a.example",
        uri: match path {
            Path::Door => b"/login/",
            Path::Session => b"/cpsess12/x",
            _ => b"/x y\n\x7f\xc3\xa9",
        },
        method: b"GET",
        agent: match agent {
            "none" => None,
            "empty" => Some(b""),
            _ if yes(browser) => Some(b"Mozilla/5.0"),
            _ => Some(b"curl/8"),
        },
    };
    let mut k = Known {
        path,
        bad_login: yes(bad_login),
        browser: panel::browser(asks.agent.unwrap_or_default()),
        waf_mode: mode(waf_env, waf_mode),
        policy_mode: mode(fp_env, fp_mode),
        decision_mode: mode(dec_env, dec_mode),
        no_policies: !yes(policies),
        alone: match alone {
            "y" => Some(true),
            "n" => Some(false),
            _ => None,
        },
        test: yes(test),
        no_waf: !yes(waf_on),
        ..Default::default()
    };
    let mut asked = String::new();
    let mut log: Vec<Vec<u8>> = vec![];
    let end: End = loop {
        let a = match next(&k) {
            Next::End(e) => break e,
            Next::Ask(a) => a,
        };
        asked.push_str(match a {
            Ask::Waf => {
                let (is, hit) = match (waf, headers) {
                    ("block", _) => (Waf::Block, Some(("block", "WAF_X", Some(402)))),
                    (_, "block") => (Waf::Headers, Some(("block", HEADER_LINES, None))),
                    ("-" | "raises", _) => (Waf::Nothing, None),
                    (tier, _) => (Waf::Hit, Some((tier, "WAF_X", Some(402)))),
                };
                k.waf = Some(is);
                if let (Some((tier, reason, id)), false) = (hit, yes(logged)) {
                    log.push(panel::waf_line(k.waf_mode, tier, reason.as_bytes(), id, &asks));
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
                    log.push(panel::policy_line(k.policy_mode, fp, b"f00d", &asks));
                }
                "F"
            }
            Ask::Clearance => {
                k.clearance = Some(match (yes(secret), clear) {
                    (false, _) => Clearance::Cannot("missing_clearance_secret"),
                    (_, "crypto_unavailable") => Clearance::Cannot("crypto_unavailable"),
                    (_, "module_error") => Clearance::Cannot("module_error"),
                    (_, "ok") => Clearance::Good,
                    (_, "missing") => Clearance::None("missing"),
                    (_, "bad_sig") => Clearance::None("bad_sig"),
                    (_, "expired") => Clearance::None("expired"),
                    (_, "scope_mismatch") => Clearance::None("scope_mismatch"),
                    _ => Clearance::None("validator_error"),
                });
                if yes(secret) { "C" } else { "" }
            }
            Ask::Denied => {
                k.denied = Some(yes(denied));
                if yes(denied) {
                    log.push(panel::denied_line(&asks));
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
                if err == "-" {
                    log.extend(panel::decision_line(k.decision_mode, &words, &asks));
                }
                "Q"
            }
            Ask::Solved => {
                k.solved = Some(yes(solved));
                "S"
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
    let or = |s: &str| if s.is_empty() { "-".to_string() } else { plain(s.as_bytes()) };
    let to = match end.to {
        Where::Panel => "panel",
        Where::Challenge => "307",
        Where::Refused => "403",
        Where::Nowhere => "404",
    };
    // (the cookie's text is the caller's own: what the Lua's has to be)
    let token = if yes(refresh) && yes(mints) { "fresh" } else { "old" };
    let secure = if port == "2082" { "" } else { "; Secure" };
    let cookie = if end.refresh { format!("cfm_clearance_p{port}={token}; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax{secure}") } else { String::new() };
    let mut line = [
        or(&asked),
        or(if end.touch && !yes(touched) { "t" } else { "" }),
        to.into(),
        or(end.up),
        or(if end.door { &scope } else { "" }),
        or(if end.door { k.clearance.unwrap().word() } else { "" }),
        or(end.action),
        or(end.to.cache().unwrap_or_default()),
        or(&cookie),
    ]
    .join(" ");
    for l in log {
        line += "\t";
        line += &plain(&l);
    }
    let why = match end.why {
        Why::BadLogin => "basic_",
        Why::Internal => "-",
        Why::Own => "api_sso_passthrough",
        Why::Exempt => "path_exempt",
        Why::Waf => "panel_waf_block_",
        Why::Policy => "panel_fp_deny_",
        Why::Decision => "panel_decision_block_",
        Why::Cleared => "challenge_pass_clearance_valid",
        Why::NoSecret => "validator_degraded_",
        Why::DaemonAway => "daemon_away_no_challenge",
        Why::Challenge => "human_entry_challenge_",
        Why::Program => "non_browser_entry_passthrough_",
        Why::Rest => "default_passthrough",
        Why::Solved => "solved_no_good_cookie",
    };
    (line, why)
}

/// As `panel_cfm.lua` writes what is not plain.
fn plain(b: &[u8]) -> String {
    b.iter().map(|&c| if c <= b' ' || c >= 127 || c == b'\\' { format!("\\x{c:02x}") } else { char::from(c).into() }).collect()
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
        let (end, rest) = theirs.split_once('\t').unwrap();
        let (why, log) = rest.split_once('\t').map_or((rest, String::new()), |(why, log)| (why, format!("\t{log}")));
        let (ours, begins) = ours(so);
        n += 1;
        // (a program without the daemon's secret is named after what it is, and goes where everybody goes then)
        let named = why.starts_with(begins) || (begins == "validator_degraded_" && why.starts_with("non_browser_entry_passthrough_"));
        if ours != format!("{end}{log}") || !named {
            bad += 1;
            if bad <= 15 {
                eprintln!("{so}\n    cfm_panel.lua  {theirs}\n    here           {begins} {ours}");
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
            for clearance in [Clearance::Good, Clearance::None("missing"), Clearance::Cannot("missing_clearance_secret")] {
                let k = Known { path, browser, clearance: Some(clearance), waf: Some(Waf::Nothing), policy: Some(Policy::None), said: Some(Said::Away), denied: Some(false), ..Known::default() };
                let Next::End(e) = next(&k) else { panic!("{k:?}") };
                assert_eq!(e.to, Where::Panel, "{k:?}");
                assert_eq!(e.why == Why::DaemonAway, path == Path::Door && browser && matches!(clearance, Clearance::None(_)), "{k:?}");
            }
        }
    }
}

/// A path cannot make fields of its own, nor push those behind it out of the line.
#[test]
fn a_path_in_the_log() {
    let of = |uri: &[u8]| {
        let a = Asks { scope: b"panel:2083", ip: b"192.0.2.1", host: b"a.example", uri, method: b"GET", agent: Some(b"a b") };
        String::from_utf8(panel::waf_line(Mode::Enforce, "block", b"WAF_X", Some(7), &a)).unwrap()
    };
    assert_eq!(
        of(b"/x ip=8.8.8.8 rule_id=1, client: y"),
        "[cfm_panel_waf] enforce=block scope=panel:2083 ip=192.0.2.1 host=a.example uri=/x\\x20ip=8.8.8.8\\x20rule_id=1,\\x20client:\\x20y method=GET reason=WAF_X rule_id=7 ua=a b"
    );
    for (uri, long) in [(vec![b'a'; 512], 512), (vec![b'a'; 513], 515), (vec![b' '; 9000], 515), (vec![0; 9000], 515)] {
        let l = of(&uri);
        let path = l.split(" uri=").nth(1).unwrap().split(' ').next().unwrap();
        assert_eq!((path.len(), l.ends_with(" method=GET reason=WAF_X rule_id=7 ua=a b")), (long, true), "{path}");
    }
}

/// Next to a live `cfm_panel.lua`: what it learnt is taken for ours, and the end held against what it did.
#[test]
fn next_to_the_lua() {
    use cfm_flow::panel::{Did, Learnt, differ, end_with};
    let k = Known { path: Path::Door, browser: true, alone: Some(false), waf: Some(Waf::Nothing), policy: Some(Policy::None), clearance: Some(Clearance::None("expired")), denied: Some(false), ..Default::default() };
    let allow = Some(Said::Decision(Decision::default()));
    let of = |k: &Known, said, away| end_with(k, &Learnt { said, away, solved: Some(false) }).map(|e| e.why);
    assert_eq!(of(&k, None, None), Err(Ask::Decision));
    assert_eq!(of(&k, allow, None), Err(Ask::PageGone));
    assert_eq!((of(&k, allow, Some(false)), of(&k, allow, Some(true)), of(&k, Some(Said::Away), None)), (Ok(Why::Challenge), Ok(Why::DaemonAway), Ok(Why::DaemonAway)));
    assert_eq!(of(&Known { waf: None, ..k }, allow, None), Err(Ask::Waf));

    let last = |away, solved| end_with(&k, &Learnt { said: allow, away: Some(away), solved }).map(|e| (e.why, e.to));
    assert_eq!((last(false, None), last(true, None)), (Err(Ask::Solved), Ok((Why::DaemonAway, Where::Panel))));
    assert_eq!(last(false, Some(true)), Ok((Why::Solved, Where::Panel)));

    let e = end_with(&k, &Learnt { said: allow, away: Some(false), solved: Some(false) }).unwrap();
    let did = Did { status: 307, up: b"cfm_panel_2083", scope: b"panel:2083", clearance: b"expired", action: b"", cache: b"no-store", location: b"/c", cookie: false };
    let is = |e: &End, k: &Known, d: Did| differ(e, k, &d, b"panel:2083", b"/c").join(",");
    assert_eq!(is(&e, &k, did), "");
    for (d, want) in [
        (Did { status: 302, ..did }, "end"),
        (Did { up: b"cfm_panel_origin", ..did }, "end"),
        (Did { up: b"cfm_block_policy", ..did }, "upstream"),
        (Did { scope: b"panel:2087", ..did }, "door"),
        (Did { clearance: b"missing", ..did }, "door"),
        (Did { action: b"x", ..did }, "action"),
        (Did { cookie: true, ..did }, "cookie"),
        (Did { cache: b"", ..did }, "cache"),
        (Did { location: b"/d", ..did }, "location"),
        (Did { location: b"", cache: b"", ..did }, "cache,location"),
    ] {
        assert_eq!(is(&e, &k, d), want);
    }
    // one that goes to cPanel: whatever that answers
    let own = Known { path: Path::Own, ..Default::default() };
    let e = end_with(&own, &Learnt::default()).unwrap();
    let did = Did { status: 403, up: b"cfm_panel_passthrough", cache: b"max-age=1", location: b"/x", ..Did::default() };
    assert_eq!(is(&e, &own, did), "");
    assert_eq!(is(&e, &own, Did { up: b"cfm_panel_origin", ..did }), "upstream");
    assert_eq!(is(&e, &own, Did { up: b"cfm_panel_2083", ..did }), "end");
    assert_eq!(is(&e, &own, Did { scope: b"panel:2083", ..did }), "door");
    // the names are in the order of the ends
    assert_eq!((panel::WHY[Why::BadLogin as usize], panel::WHY[Why::DaemonAway as usize], panel::WHY[Why::Solved as usize], panel::WHY.len()), ("bad_login", "daemon_away", "solved", Why::Solved as usize + 1));
}
