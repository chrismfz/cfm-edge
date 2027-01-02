//! `node.policy` is CFM's (`scripts/tests/fixtures/edge_node.policy`), as its daemon writes it.
use cfm_cache::node::{Node, Switches};

#[path = "../../cfm_waf/src/sha256.rs"]
#[allow(dead_code)]
mod sha256;

fn of(rows: &str) -> Result<Node, String> {
    let about = "7 1700000000";
    let sum: String = sha256::digest(format!("{about}\n{rows}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    Node::open(format!("CFMNODE1 {about} {sum}\n{rows}").as_bytes(), |b| Some(sha256::digest(b)))
}

const ALL: &str = "s cookie_refresh 1\ns cookie_life 3600\ns cadence 0\ns policies 1\ns site_cache 1\ns micro_cache 0\n";

#[test]
fn as_cfm_writes_it() {
    let n = Node::open(include_bytes!("node.policy"), |b| Some(sha256::digest(b))).unwrap();
    let all = Switches { refresh: true, life: 3600, cadence: false, policies: true, cache: true, pages: false };
    assert_eq!((n.seq(), n.written(), n.whole(), n.counts()), (7, 1_700_000_000, Some(all), [2, 0]));
    for (ip, is) in [("203.0.113.7", true), ("::ffff:203.0.113.7", true), ("2001:db8::7", true), ("203.0.113.8", false), ("2001:db8::8", false)] {
        assert_eq!(n.tests(ip.parse().unwrap()), is, "{ip}");
    }
    assert_eq!((n.panel(), n.policies(), n.clearance()), ([Some("logonly"), None, Some("off")], Some(true), Some((3600, true))));
    assert_eq!(n.waf(), Some(&[("402".to_string(), "logonly".to_string()), ("block_ttl_sec".into(), "60".into())][..]));
    assert!(Node::open(&include_bytes!("node.policy")[..60], |b| Some(sha256::digest(b))).is_err());
}

/// They are no part of what the sites need: without them, and with them, it is whole.
#[test]
fn the_panel_ports() {
    let n = of(&format!("{ALL}end 6\n")).unwrap();
    assert_eq!((n.panel(), n.whole().is_some()), ([None; 3], true));
    let n = of(&format!("{ALL}p decision enforce\np policy off\nend 8\n")).unwrap();
    assert_eq!((n.panel(), n.whole().is_some()), ([None, Some("off"), Some("enforce")], true));
    assert!(of(&format!("{ALL}p waf off\np waf off\nend 8\n")).unwrap().whole().is_none());
}

/// What the node sets for its WAF. Which names and values there are is for who reads them.
#[test]
fn the_wafs() {
    assert_eq!(of(&format!("{ALL}end 6\n")).unwrap().waf(), None);
    let n = of(&format!("{ALL}w on\nend 7\n")).unwrap();
    assert_eq!((n.waf(), n.whole().is_some()), (Some(&[][..]), true));
    let n = of(&format!("{ALL}w on\nw block_ttl_sec 60\nw 402 logonly\nend 9\n")).unwrap();
    let own = [("block_ttl_sec".to_string(), "60".to_string()), ("402".into(), "logonly".into())];
    assert_eq!((n.waf(), n.whole().is_some()), (Some(&own[..]), true));
    // without the first the daemon does not speak for all of them
    assert_eq!(of(&format!("{ALL}w 402 logonly\nend 7\n")).unwrap().waf(), None);
    for bad in ["w on\nw on", "w 402 block\nw 402 logonly", "w 402 \nw on", "w  x\nw on", "w a b c\nw on"] {
        assert!(of(&format!("{ALL}{bad}\nend 8\n")).unwrap().whole().is_none(), "{bad}");
    }
}

#[test]
fn not_whole() {
    assert!(of(&format!("{ALL}end 6\n")).unwrap().whole().is_some());
    // one is not there
    for l in ALL.lines() {
        assert!(of(&format!("{}end 5\n", ALL.replace(&format!("{l}\n"), ""))).unwrap().whole().is_none(), "{l}");
    }
    // one too many, or that this build does not know
    for l in ["s cadence 1", "s new 1", "s cadence 2", "s cadence", "t ", "t 1.2.3", "t 1.2.3.4 5", "x", "", "s cookie_life 60", "p waf", "p waf on", "p waf off 1", "p other off"] {
        assert!(of(&format!("{ALL}{l}\nend 7\n")).unwrap().whole().is_none(), "{l}");
    }
    for life in ["0", "2592001", "-1", "x", "99999999999999999999"] {
        assert!(of(&format!("{}end 6\n", ALL.replace("3600", life))).unwrap().whole().is_none(), "{life}");
    }
    for bad in [ALL.to_string(), format!("{ALL}end 5\n"), format!("{ALL}end 6"), "end 0".into()] {
        assert!(of(&bad).is_err(), "{bad}");
    }
}
