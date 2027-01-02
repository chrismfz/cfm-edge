//! What a node sets for its WAF, outside of the judge.

use cfm_flow::body::Budgets;
use cfm_flow::settings::{Settings, TooMany};

/// What CFM's `cfm_waf.lua` goes by where the daemon's file does not say, its `CFG`, is the same: `make test-rust` has its directory in `CFM_LUA`.
#[test]
fn as_the_lua_ships_them() {
    let Some(dir) = std::env::var_os("CFM_LUA") else {
        // (with CFM_FLOW_LUA, `make test-rust`'s, it has to run)
        assert!(std::env::var_os("CFM_FLOW_LUA").is_none(), "CFM_LUA is not set");
        return eprintln!("not compared with CFM's Lua: CFM_LUA is not set");
    };
    let out = std::process::Command::new("luajit")
        .arg("-e")
        .arg(
            r#"package.path = os.getenv("CFM_LUA") .. "/?.lua"
            ngx = { now = os.time, log = function() end, decode_base64 = function() end, ERR = 0, WARN = 1, INFO = 2 }
            local c, n = require("cfm_waf").get_config(), { [true] = "1", [false] = "0" }
            for _, k in ipairs { "enabled", "wc_cart_crawl_redirect", "push_cooldown_sec", "max_header_lines", "max_header_lines_mode", "body_scan_wide" } do print(k, n[c[k]] or c[k]) end
            for k, v in pairs(c.body_scan_budget) do print("body_scan_budget_" .. k, v) end
            print("auth_window_sec", c.auth_window_sec)"#,
        )
        .env("CFM_LUA", dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let (mut s, mut n) = (Settings::default(), 0);
    // (so that what it says is what it is held to, and nothing that was there already)
    for (name, other) in [("enabled", "0"), ("wc_cart_crawl_redirect", "0"), ("push_cooldown_sec", "1"), ("max_header_lines", "0"), ("max_header_lines_mode", "block"), ("body_scan_wide", "1")] {
        assert!(s.set(name, other));
    }
    for l in String::from_utf8(out.stdout).unwrap().lines() {
        let (name, value) = l.split_once('\t').unwrap();
        if name == "auth_window_sec" {
            assert_eq!(value, cfm_waf::judge::Node::default().logins.0.to_string());
        } else {
            assert!(s.set(name, value), "{l}");
        }
        n += 1;
    }
    assert_eq!((n, s.differ(&Settings::default())), (12, vec![]));
}

/// What it is without a word of the daemon's.
#[test]
fn as_it_ships() {
    let s = Settings::default();
    assert_eq!((s.enabled, s.redirect, s.push_secs, s.wide), (true, true, 60, 32_768));
    assert_eq!((s.max_headers(), s.more_headers()), (1000, Some(TooMany::Logged)));
    assert_eq!(s.budgets, Budgets { other: 2048, form: 8192, json: 32_768, xml: 16_384, multipart: 16_384 });
    assert!(s.differ(&Settings::default()).is_empty());
}

#[test]
fn one_by_one() {
    for (name, value, differs) in [
        ("enabled", "0", "enabled"),
        ("wc_cart_crawl_redirect", "0", "wc_cart_crawl_redirect"),
        ("push_cooldown_sec", "86400", "push_cooldown_sec"),
        ("max_header_lines", "200", "max_header_lines"),
        ("max_header_lines_mode", "block", "max_header_lines_mode"),
        ("body_scan_budget_other", "1", "body_scan_budget"),
        ("body_scan_budget_urlencoded", "32768", "body_scan_budget"),
        ("body_scan_budget_json", "100", "body_scan_budget"),
        ("body_scan_budget_xml", "100", "body_scan_budget"),
        ("body_scan_budget_multipart", "100", "body_scan_budget"),
        ("body_scan_wide", "0", "body_scan_wide"),
    ] {
        let mut s = Settings::default();
        assert!(s.set(name, value), "{name}={value}");
        assert_eq!(s.differ(&Settings::default()), [differs], "{name}={value}");
    }
}

/// What is no value leaves what was there.
#[test]
fn none_of_these() {
    for (name, value) in [
        ("enabled", "false"),
        ("enabled", ""),
        ("enabled", "2"),
        ("push_cooldown_sec", "0"),
        ("push_cooldown_sec", "86401"),
        ("push_cooldown_sec", "+60"),
        ("push_cooldown_sec", "1.5"),
        ("max_header_lines", "-1"),
        ("max_header_lines_mode", "off"),
        ("body_scan_budget_json", "0"),
        ("body_scan_budget_json", "32769"),
        ("body_scan_budget", "8192"),
        ("body_scan_wide", "32769"),
        ("max_scan_len", "2048"),
        ("auth_window_sec", "20"),
        ("", ""),
    ] {
        let mut s = Settings::default();
        assert!(!s.set(name, value), "{name}={value}");
        assert!(s.differ(&Settings::default()).is_empty(), "{name}={value}");
    }
}

/// Fewer than a hundred lines are never read; 0 is all of them, and nobody minds more.
#[test]
fn header_lines() {
    let of = |n: &str| {
        let mut s = Settings::default();
        assert!(s.set("max_header_lines", n) && s.set("max_header_lines_mode", "block"));
        (s.max_headers(), s.more_headers())
    };
    assert_eq!((of("0"), of("5"), of("100"), of("5000")), ((1000, None), (100, Some(TooMany::Refused)), (100, Some(TooMany::Refused)), (5000, Some(TooMany::Refused))));
}

/// What CFM's daemon hands over for each line of `[waf]` is taken, here or by the judge, and never by both.
#[test]
fn what_cfm_hands_over() {
    let (mut here, mut there) = (0, 0);
    for l in include_str!("waf_settings.txt").lines().filter(|l| !l.starts_with('#')) {
        let given = l.split('\t').nth(2).unwrap();
        let Some((name, value)) = given.split_once(' ') else { continue };
        match (Settings::default().set(name, value), cfm_waf::judge::Node::default().set(name, value)) {
            (true, false) => here += 1,
            (false, true) => there += 1,
            both => panic!("{l}: {both:?}"),
        }
    }
    assert!(here > 10 && there > 20, "{here} {there}");
}
