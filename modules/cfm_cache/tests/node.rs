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

const ALL: &str = "s cookie_refresh 1\ns cookie_life 3600\ns origin_keepalive 1\ns cadence 0\ns policies 1\ns site_cache 1\ns micro_cache 0\n";

#[test]
fn as_cfm_writes_it() {
    let n = Node::open(include_bytes!("node.policy"), |b| Some(sha256::digest(b))).unwrap();
    let all = Switches { refresh: true, life: 3600, keepalive: true, cadence: false, policies: true, cache: true, pages: false };
    assert_eq!((n.seq(), n.written(), n.whole(), n.counts()), (7, 1_700_000_000, Some(all), [2, 0]));
    for (ip, is) in [("203.0.113.7", true), ("::ffff:203.0.113.7", true), ("2001:db8::7", true), ("203.0.113.8", false), ("2001:db8::8", false)] {
        assert_eq!(n.tests(ip.parse().unwrap()), is, "{ip}");
    }
    assert!(Node::open(&include_bytes!("node.policy")[..60], |b| Some(sha256::digest(b))).is_err());
}

#[test]
fn not_whole() {
    assert!(of(&format!("{ALL}end 7\n")).unwrap().whole().is_some());
    // one is not there
    for l in ALL.lines() {
        assert!(of(&format!("{}end 6\n", ALL.replace(&format!("{l}\n"), ""))).unwrap().whole().is_none(), "{l}");
    }
    // one too many, or that this build does not know
    for l in ["s cadence 1", "s new 1", "s cadence 2", "s cadence", "t ", "t 1.2.3", "t 1.2.3.4 5", "x", "", "s cookie_life 60"] {
        assert!(of(&format!("{ALL}{l}\nend 8\n")).unwrap().whole().is_none(), "{l}");
    }
    for life in ["0", "2592001", "-1", "x", "99999999999999999999"] {
        assert!(of(&format!("{}end 7\n", ALL.replace("3600", life))).unwrap().whole().is_none(), "{life}");
    }
    for bad in [ALL.to_string(), format!("{ALL}end 6\n"), format!("{ALL}end 7"), "end 0".into()] {
        assert!(of(&bad).is_err(), "{bad}");
    }
}
