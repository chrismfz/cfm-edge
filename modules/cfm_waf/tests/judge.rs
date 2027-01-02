//! The judge (`src/judge.rs`) against the `check()` that CFM's Lua had, which stands in CFM's
//! `edge-native/0021-waf-verdict` (`make test-rust`): the same hits, page, modes and excludes to
//! both, and every hit that is recorded has to be the same, in the same order, with its action,
//! time and reason; so do the headline, what is logged, and which logins were counted on the way.
//! A rule that came after that Lua has nothing to be compared with, nor has one that is judged
//! otherwise on purpose since (`OTHERWISE`): a test of its own says what it does.
//!
//! A dense random case ends at its first block and shows little: the cases go rule by rule
//! and by pairs, then by threes of those that look at each other, then at random. A last
//! test plants mistakes in the rules file and wants each of them found.
use cfm_waf::json::{self, Value};
use cfm_waf::judge::{evidence_text, high_risk, After, Case, Host, Judge, Mode, Names, Node, Recorded, Site, Verdict, LATE};
use cfm_waf::{escape, Asked, Hit};
use lua::Gen;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

#[allow(dead_code)]
mod lua;

#[derive(Clone, Copy, Debug, Default)]
struct Page {
    method: &'static str,
    /// as sent
    raw: &'static str,
    host: &'static str,
    cookie: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: usize,
    unread: bool,
    client: &'static str,
    peer: &'static str,
}

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
const PARTS: (&str, &str) = ("content-type", "multipart/form-data; boundary=b");
const LOGIN: &str = "a=b; Wordpress_Logged_In_0a=admin";
const PLAIN: Page = Page {
    method: "POST",
    raw: "/x?a=1",
    host: "shop.example",
    cookie: "",
    headers: &[PARTS],
    body: 3,
    unread: false,
    client: "203.0.113.5",
    peer: "198.51.100.7",
};

/// The first few are those that pairs of rules are tried on.
const PAGES: &[Page] = &[
    PLAIN,
    Page { raw: "/wp-admin/update.php?action=upload-plugin", ..PLAIN },
    Page { raw: "/wp-admin/admin-ajax.php", cookie: LOGIN, body: 40_000, headers: &[FORM], ..PLAIN },
    Page { method: "GET", headers: &[], body: 0, client: "192.0.80.9", peer: "", ..PLAIN },
    // no more pairs from here on
    Page { method: "GET", body: 0, unread: true, headers: &[], ..PLAIN },
    Page { method: "post", client: "::ffff:192.0.65.1", ..PLAIN },
    Page { method: "PUT", headers: &[("content-type", "text/plain")], ..PLAIN },
    Page { method: "PATCH", raw: "/Remote.php/dav", headers: &[], ..PLAIN },
    Page { method: "PUT", host: "webdisk.example.com", headers: &[("content-type", "image/png")], ..PLAIN },
    Page { host: "webdisk.example.com", ..PLAIN },
    Page { raw: "/remote.php/a", ..PLAIN },
    Page { raw: "/wp-admin/update.php?x=1&Action=upload-theme&b", ..PLAIN },
    Page { raw: "/wp-admin/update.php?action=upload-plugins", ..PLAIN },
    Page { raw: "/wp-json/code-snippets/v1", ..PLAIN },
    Page { raw: "/wp-json/string-locator/v1", ..PLAIN },
    Page { raw: "/index.php?option=com_sppagebuilder&task=asset.uploadCustomIcon", ..PLAIN },
    Page { raw: "/index.php?option=com_&task=asset.upload", ..PLAIN },
    Page { raw: "/option=com_x?task=asset.upload", ..PLAIN },
    Page { raw: "/wp-admin/theme-editor.php", cookie: LOGIN, ..PLAIN },
    Page { raw: "/blog/wp-admin/post.php", cookie: LOGIN, headers: &[FORM], body: 40_000, ..PLAIN },
    Page { raw: "/blog/wp-admin/post.php", headers: &[("content-type", "application/json")], ..PLAIN },
    Page { raw: "/wp-admin/admin-post.php", ..PLAIN },
    Page { raw: "/administrator/index.php", headers: &[("Content-Type", "text/XML")], ..PLAIN },
    Page { raw: "/cpsess12/3rdparty/roundcube/?_task=mail&_action=upload", host: "webmail.example.com", ..PLAIN },
    Page { raw: "/cpsess12/3rdparty/roundcube/?_action=upload-x", host: "webmail.example.com", ..PLAIN },
    Page { raw: "/cpsess12/3rdparty/roundcube/../?_action=upload", host: "webmail.example.com", ..PLAIN },
    Page { raw: "/cpsess12/3rdparty/roundcube/?_action=upload", ..PLAIN },
    Page { raw: "/cpsess/x", host: "cpanel.example.com", ..PLAIN },
    Page { raw: "/getbackup/x", ..PLAIN },
    Page { raw: "/get9backup/x", ..PLAIN },
    Page { raw: "/xmlrpc.php", headers: &[("content-type", "text/xml")], body: 5000, ..PLAIN },
    Page { headers: &[PARTS, ("referer", "https://u@Shop.example:443/a")], ..PLAIN },
    Page { headers: &[PARTS, ("Origin", "https://a.shop.example.")], ..PLAIN },
    Page { host: "a.shop.example:80", headers: &[PARTS, ("origin", "https://b.shop.example")], ..PLAIN },
    Page { headers: &[PARTS, ("referer", "https://other.test/")], ..PLAIN },
    Page { host: "a.b", headers: &[PARTS, ("host", "[2001:db8::1]:8080"), ("referer", "http://[2001:db8::1]/")], ..PLAIN },
    Page { headers: &[PARTS, ("sec-fetch-site", "Same-Origin")], ..PLAIN },
    Page { headers: &[PARTS, ("sec-fetch-site", "same-origin"), ("referer", "https://other.test/")], ..PLAIN },
    Page { headers: &[PARTS, ("x-hub-signature-256", "a")], ..PLAIN },
    Page { headers: &[PARTS, ("x-api-key", "a")], ..PLAIN },
    Page { headers: &[PARTS, ("x-csrf-token", "a")], ..PLAIN },
    Page { headers: &[PARTS, ("x-auth-token", "")], ..PLAIN },
    Page { headers: &[PARTS, ("x-auth-token", "b")], ..PLAIN },
    Page { headers: &[PARTS, ("authorization", "")], ..PLAIN },
    Page { headers: &[("content-type", "application/octet-stream")], peer: "203.0.113.5", ..PLAIN },
    Page { headers: &[("content-type", " multipart/mixed")], body: 9000, ..PLAIN },
    Page { headers: &[("content-type", ""), ("Content-Type", "multipart/form-data"), ("content-type", "text/plain")], ..PLAIN },
    Page { headers: &[PARTS, ("referer", " "), ("Referer", "https://shop.example/")], ..PLAIN },
    Page { headers: &[PARTS, ("x-auth-token", ""), ("X-Auth-Token", "b")], ..PLAIN },
    Page { headers: &[("content-type", "\x0bmultipart/form-data")], ..PLAIN },
    Page { headers: &[PARTS, ("referer", "https://\x0bshop.example\x0c/")], ..PLAIN },
    Page { client: "54.217.201.243", ..PLAIN },
    Page { client: "54.232.116.4", ..PLAIN },
    Page { client: "122.248.245.244", ..PLAIN },
    Page { client: "195.234.108.1", ..PLAIN },
    Page { client: "10.1.2.3", ..PLAIN },
];
const PAIRED: usize = 4;

impl Page {
    fn uri(&self) -> &'static str {
        self.raw.split('?').next().unwrap()
    }

    fn query(&self) -> &'static str {
        self.raw.split_once('?').map_or("", |(_, q)| q)
    }

    /// What CFM gives the engine to read of a body of this type.
    fn budget(&self) -> usize {
        let lines = self.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("content-type"));
        let ct = lines.map(|(_, v)| v.trim_matches([' ', '\t'])).find(|v| !v.is_empty()).unwrap_or_default();
        let ct = ct.to_lowercase();
        let of = [
            ("multipart/form-data", 16384),
            ("application/x-www-form-urlencoded", 8192),
            ("/json", 32768),
            ("+json", 32768),
            ("/xml", 16384),
            ("+xml", 16384),
        ];
        of.iter().filter(|(t, _)| ct.contains(t)).map(|(_, n)| *n).max().unwrap_or(2048)
    }

    /// Is there more of the body than the rules read?
    fn longer(&self) -> bool {
        self.budget() < self.body.min(32768)
    }

    fn lua(&self) -> String {
        let mut s = format!(
            "Q{{method={},uri={},raw_uri={},args={},host={},cookie={},ip={},peer={},body=({}):rep({}),body_unread={},headers={{",
            quote(self.method.as_bytes()),
            quote(self.uri().as_bytes()),
            quote(self.raw.as_bytes()),
            quote(self.query().as_bytes()),
            quote(self.host.as_bytes()),
            quote(self.cookie.as_bytes()),
            quote(self.client.as_bytes()),
            quote(self.peer.as_bytes()),
            "'x'",
            self.body,
            self.unread,
        );
        // as nginx's Lua gives them: any case finds them, trimmed, and lines of one name together
        let mut done = HashSet::new();
        for (n, _) in self.headers.iter().filter(|(n, _)| done.insert(n.to_lowercase())) {
            let lines = self.headers.iter().filter(|(m, _)| m.eq_ignore_ascii_case(n));
            let lines: Vec<String> = lines.map(|(_, v)| quote(v.trim_matches([' ', '\t']).as_bytes())).collect();
            let all = if lines.len() > 1 { format!("{{{}}}", lines.join(",")) } else { lines[0].clone() };
            let _ = write!(s, "[{}]={all},", quote(n.to_lowercase().as_bytes()));
        }
        s + "}}"
    }
}

fn quote(b: &[u8]) -> String {
    let mut s = String::from("\"");
    for c in b {
        match c {
            b' ' | b'!' | b'#'..=b'[' | b']'..=b'~' => s.push(char::from(*c)),
            _ => {
                let _ = write!(s, "\\{c:03}");
            }
        }
    }
    s + "\""
}

/// One hit that the engine can say: of a rule on a request, or on a body (`body`).
#[derive(Clone, Debug)]
struct One {
    id: u32,
    tag: &'static str,
    value: &'static [u8],
    number: u32,
    body: bool,
    key: Option<&'static str>,
    past: bool,
}

/// `fixtures/judge.tsv`: the tags that the rules say, with what stands beside them. Then what
/// CFM's file names and that does not: a rule that came since.
fn every() -> Vec<One> {
    let mut all = Vec::new();
    for l in include_str!("fixtures/judge.tsv").lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&'static str> = l.split('\t').collect();
        let [id, side, tags, value, number] = f[..] else {
            panic!("judge.tsv: {l}");
        };
        for tag in tags.split(' ') {
            for past in side.chars() {
                all.push(One {
                    id: id.parse().unwrap(),
                    tag,
                    value: value.as_bytes(),
                    number: number.parse().unwrap(),
                    body: past != 'r',
                    key: (past != 'r' && !value.is_empty()).then_some(value),
                    past: past == 'p',
                });
            }
        }
    }
    let Some(cfm) = cfm() else { return all };
    let Value::Arr(rules) = rules(&cfm) else { panic!("the rules") };
    for r in &rules {
        let Value::Obj(m) = r else { panic!("a rule") };
        let get = |key: &str| m.iter().find(|(k, _)| k == key).map(|(_, v)| v);
        let Some(Value::Int(id)) = get("id") else { panic!("a rule's id") };
        let id = u32::try_from(*id).unwrap();
        let mut named = Vec::new();
        tags(r, &mut named);
        let known: HashSet<&str> = all.iter().filter(|h| h.id == id).map(|h| h.tag).collect();
        // the one tag of a rule with a check is its name: the check says others
        let many = named.len() > 1;
        named.retain(|t| !known.contains(&t[..]) && (many || known.is_empty()));
        let body = get("phase") == Some(&Value::Str("body".into()));
        all.extend(named.into_iter().map(|t| One { id, tag: t.leak(), value: b"", number: 0, body, key: None, past: false }));
    }
    all
}

#[derive(Clone, Debug, Default)]
struct Asks {
    page: usize,
    hits: Vec<One>,
    nr: Vec<u32>,
    body_nr: Vec<u32>,
    wide: Vec<One>,
    /// what the rules say of the body of another method, as if a POST had sent it
    posted: Vec<One>,
    skip: Vec<u32>,
    critical: bool,
    modes: Vec<(u32, &'static str)>,
    over: bool,
    media: bool,
    name: Option<&'static str>,
}

const OFFSET: usize = 77;

impl Asks {
    fn lua(&self) -> String {
        let mut s = format!("C{{q={}", self.page + 1);
        let on_request = |l: &[One]| -> String {
            let of = l.iter().filter(|h| !h.body);
            of.map(|h| format!("{{{},{},{},{}}},", h.id, quote(h.tag.as_bytes()), quote(h.value), h.number)).collect()
        };
        let _ = write!(s, ",r={{{}}},wide={{{}}},b={{", on_request(&self.hits), on_request(&self.wide));
        for h in self.hits.iter().filter(|h| h.body) {
            let key = h.key.map_or("false".into(), |k| quote(escape(k.as_bytes()).as_bytes()));
            let at = if h.id == 614 { h.number as usize } else { OFFSET };
            let _ = write!(s, "{{{},{},{key},{at},{}}},", h.id, quote(h.tag.as_bytes()), h.past);
        }
        let ids = |l: &[u32]| l.iter().map(|i| format!("{i},")).collect::<String>();
        let _ = write!(s, "}},nr={{{}}},skip={{{}}}", ids(&self.nr), ids(&self.skip));
        if !self.body_nr.is_empty() {
            let _ = write!(s, ",bnr={{{}}}", ids(&self.body_nr));
        }
        let modes: String = self.modes.iter().map(|(id, m)| format!("[{id}]=\"{m}\",")).collect();
        let _ = write!(s, ",modes={{{modes}}},critical={},over={},media={}", self.critical, self.over, self.media);
        if let Some(n) = self.name {
            let _ = write!(s, ",name={}", quote(n.as_bytes()));
        }
        s + "}"
    }

    fn found(h: &One) -> Hit {
        Hit {
            id: h.id,
            tag: h.tag.into(),
            target: "raw",
            key: h.key.map(|k| k.as_bytes().to_vec()),
            offset: if h.id == 614 { h.number as usize } else { OFFSET },
            past: h.past,
            value: if h.body { Vec::new() } else { h.value.to_vec() },
            number: h.number,
        }
    }

    /// The judge's answer, written as judge_twin.lua writes the Lua's.
    fn judged(&self, judge: &Judge, node: &Node, page: &Page) -> String {
        let body = vec![b'x'; page.body];
        let headers: Vec<(&[u8], &[u8])> = page.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let asked = Asked {
            method: page.method.as_bytes(),
            uri: Some(page.uri().as_bytes()),
            raw_uri: Some(page.raw.as_bytes()),
            query: Some(page.query().as_bytes()),
            host: Some(page.host.as_bytes()),
            cookie: Some(page.cookie.as_bytes()),
            body: Some(&body),
            body_unread: page.unread,
            client: Some(page.client.as_bytes()),
            peer: Some(page.peer.as_bytes()),
            headers: &headers,
            ..Asked::default()
        };
        let of = |body: bool| -> Vec<Hit> { self.hits.iter().filter(|h| h.body == body).map(Self::found).collect() };
        let node = Node { modes: self.modes.iter().map(|(id, m)| (*id, Mode::of(m).unwrap())).collect(), ..node.clone() };
        let mut host = Answers { of: self, longer: page.longer(), asked: Vec::new() };
        // the Lua reads the line of a body's hits only with a body
        let (body_hits, body_nr) = if page.body > 0 { (of(true), &self.body_nr[..]) } else { (Vec::new(), &[][..]) };
        let case = Case {
            asked: &asked,
            names: names(page),
            request: &of(false),
            request_nr: &self.nr,
            body: &body_hits,
            body_nr,
            site: &Site::read(&self.skip),
            critical_only: self.critical,
            node: &node,
        };
        let v = judge.judge(&case, &mut host);
        never_less_when_it_falls_over(judge, &case, &v);
        with_modes_of_its_own(judge, &case, &v, &self.skip, &|| Answers { of: self, longer: page.longer(), asked: Vec::new() });
        let one = |r: &cfm_waf::judge::Recorded| {
            let mut s = format!("{} {} {} ", r.id, r.action.name(), r.ttl);
            for c in &r.reason {
                match c {
                    b' '..=b'~' => s.push(char::from(*c)),
                    _ => {
                        let _ = write!(s, "\\x{c:02x}");
                    }
                }
            }
            s
        };
        let mut out = vec![v.headline().map_or("-".into(), one)];
        out.extend(v.hits.iter().map(one));
        use Mode::{Block, Challenge, ChallengeV2, Logonly};
        for (challenge, high) in [(Logonly, Block), (Logonly, Logonly), (Block, Block), (Challenge, ChallengeV2)] {
            out.push(judge.cleared(&v, After { challenge, high_risk: high }).map_or("cleared -".into(), |c| {
                let h = one(&v.hits[c.head]);
                format!("cleared {} {} {} {}", v.hits[c.head].id, c.action.name(), c.converted, h.splitn(4, ' ').nth(3).unwrap())
            }));
        }
        let evidence: Vec<String> = v.evidence.iter().map(|(id, e)| format!("{id}={}", evidence_text(e))).collect();
        out.push(format!("evidence {}", evidence.join("\u{1}")));
        out.push(format!("asked {}", host.asked.join(" ")));
        out.join("\u{2}")
    }
}

fn names(page: &Page) -> Names {
    let first = page.host.split('.').next().unwrap();
    Names {
        panel: ["cpanel", "webmail"].contains(&first),
        webdisk: first == "webdisk",
    }
}

/// What stands in for a verdict lets nobody through that the judge would have stopped, with a solved
/// challenge or without one. Not of a login over its limit, for which nobody was asked: 502 has hits that need no count.
fn never_less_when_it_falls_over(judge: &Judge, case: &Case, v: &Verdict) {
    for high in [Mode::Block, Mode::Logonly] {
        let after = After { challenge: Mode::Logonly, high_risk: high };
        let (instead, cleared) = judge.strongest(case, after);
        let said = instead.headline().map_or(Mode::Disabled, |h| h.action);
        let for_cleared = cleared.map_or(Mode::Disabled, |c| c.action);
        // 614's own hit is of rules that said nothing here
        let only_counted = |h: &&Hit| [501, 512].contains(&h.id) || (h.id, &h.tag[..], h.number) == (502, "AUTH_WP_LOGIN_HEAD", 0);
        let in_body = |id: u32| case.body.iter().any(|h| h.id == id && !h.past);
        let counted: Vec<u32> = case.request.iter().filter(only_counted).map(|h| h.id).filter(|id| !in_body(*id)).collect();
        let mut left = v.hits.iter().filter(|h| h.id != 614 && !counted.contains(&h.id));
        assert!(left.clone().all(|h| h.action <= said.max(Mode::Logonly)), "{:?} {v:?} {instead:?}", case.request);
        let of = |h: &Recorded| match h.action {
            Mode::Challenge | Mode::ChallengeV2 | Mode::ChallengeClick if h.was.is_some() => Mode::Logonly,
            Mode::Challenge | Mode::ChallengeV2 | Mode::ChallengeClick if high_risk(&h.reason) => after.high_risk,
            Mode::Challenge | Mode::ChallengeV2 | Mode::ChallengeClick => after.challenge,
            m => m,
        };
        assert!(left.all(|h| of(h) <= for_cleared.max(Mode::Logonly)), "{:?} {v:?} {cleared:?}", case.request);
    }
}

/// The same request on a site that sets what a rule does there: each rule that hit, each mode, and all of them
/// only to log.
fn with_modes_of_its_own<'a>(judge: &Judge, case: &Case, v: &Verdict, excluded: &[u32], answers: &dyn Fn() -> Answers<'a>) {
    let after = After { challenge: Mode::Logonly, high_risk: Mode::Block };
    let ask = |more: &[u32], excluded: &[u32]| {
        let site = Site::read(&[excluded, more].concat());
        let case = Case { site: &site, ..*case };
        let mut host = answers();
        let new = judge.judge(&case, &mut host);
        never_less_when_it_falls_over(judge, &case, &new);
        let counted = |q: &&String| q.starts_with("over:") || *q == "as_post";
        let asked: Vec<&String> = host.asked.iter().filter(counted).collect();
        assert_eq!(asked.len(), asked.iter().collect::<HashSet<_>>().len(), "asked twice: {asked:?}");
        (judge.cleared(&new, after), new)
    };
    // a rule that bans stands in front (`LATE`); 201's block is a refusal alone, wherever it stands
    let bans = |id: u32| !judge.held(id) && id != 201 && judge.order().any(|(pos, i)| i == id && pos < LATE);
    let ids: BTreeSet<u32> = case.request.iter().chain(case.body).map(|h| h.id).collect();

    let (cleared, new) = ask(&[Site::entry(0, Mode::Logonly)], excluded);
    assert!(new.hits.iter().all(|h| h.action == Mode::Logonly && h.was.is_some()), "{new:?}");
    assert!(cleared.is_none_or(|c| c.action == Mode::Logonly));
    for h in &v.hits {
        let same = new.hits.iter().find(|n| (n.id, &n.reason) == (h.id, &h.reason));
        assert_eq!(same.map(|n| n.was), Some(Some(h.action)), "{h:?} {v:?} {new:?}");
    }
    // (512 counts what 511 lets go, here as where it is excluded)
    for id in ids.iter().copied().filter(|id| *id != 511 && !excluded.contains(id)) {
        for mode in [Mode::Logonly, Mode::ChallengeV2, Mode::Block] {
            let (cleared, new) = ask(&[Site::entry(id, mode)], excluded);
            // (333 is 329 with a login's cookie, and 613 goes with 604)
            let its = |i: u32| i == id || ([(329, 333), (604, 613)].contains(&(id, i)) && !excluded.contains(&i));
            assert!(new.hits.iter().all(|h| h.was.is_some() == its(h.id) && (!its(h.id) || h.action <= mode)), "{id} {mode:?} {new:?}");
            // the other rules do what they did
            for h in new.hits.iter().filter(|h| !its(h.id) && h.id != 614) {
                let had = v.hits.iter().find(|o| (o.id, &o.reason) == (h.id, &h.reason));
                assert!(had.is_none_or(|o| o.action == h.action), "{id} {mode:?}: {h:?}, {had:?}");
            }
            let was = v.hits.iter().filter(|h| h.id == id).map(|h| h.action).max();
            // what it does less hides nothing of the others
            // (531 speaks where 530 only logs, as where it is off: a block of its own ends the list)
            let ended = id == 530 && new.hits.iter().any(|h| h.id == 531 && h.action == Mode::Block);
            if mode < Mode::Block && was.is_some_and(|w| mode <= w) && !ended {
                // (614 speaks for rules that would act: not for one that only logs here)
                for h in v.hits.iter().filter(|h| h.id != id && h.id != 614) {
                    let still = |n: &&Recorded| n.id == h.id && (n.reason == h.reason || h.id == 448);
                    assert!(new.hits.iter().any(|n| still(&n)), "{id} {mode:?}: {h:?} is gone: {v:?} {new:?}");
                }
            }
            // a block that is the site's alone never takes the place of one that bans
            if let (Some(h), Some(n)) = (v.headline().filter(|h| h.action == Mode::Block && h.id != id && bans(h.id)), new.headline()) {
                assert!(!n.raised(), "{id} {mode:?}: {h:?} {v:?} {new:?}");
            }
            // only to log is never more than to be excluded, with a solved challenge or without one
            if mode == Mode::Logonly {
                let (off_cleared, off) = ask(&[Site::entry(id, Mode::Disabled)], excluded);
                let most = |v: &Verdict| v.headline().map_or(Mode::Logonly, |h| h.action.max(Mode::Logonly));
                assert!(most(&new) <= most(&off), "{id}: {new:?} {off:?}");
                let most = |c: Option<cfm_waf::judge::Cleared>| c.map_or(Mode::Logonly, |c| c.action.max(Mode::Logonly));
                // (only the headline is converted, so where another rule heads it the two are not to compare)
                let same = off.headline().is_none_or(|o| new.hits.iter().any(|n| n.id == o.id));
                assert!(!same || most(cleared) <= most(off_cleared), "{id}, cleared: {new:?} {off:?}");
            }
            // nor does a mode let a solved challenge through where both nothing set and the rule off would refuse it
            // (444 speaks only where the rule is off, not where it does something else: what refuses has to be here too;
            // and 614 goes only where the rule is off, or only logs: where it stays it heads as on any site)
            let refuses = |c: Option<cfm_waf::judge::Cleared>| c.is_some_and(|c| c.action == Mode::Block);
            let (off_cleared, off) = ask(&[Site::entry(id, Mode::Disabled)], excluded);
            let both = refuses(judge.cleared(v, after)) && off_cleared.is_some_and(|c| c.action == Mode::Block && new.hits.iter().any(|n| n.id == off.hits[c.head].id));
            let goes = new.hits.iter().any(|h| h.id == 614) && !off.hits.iter().any(|h| h.id == 614);
            assert!(!both || goes || refuses(cleared), "{id} {mode:?}: {v:?} {new:?} {off:?}");
            // who solved the site's challenge is through, but for what another rule says
            if let (Some(c), Some(h)) = (cleared, new.headline()) {
                let alone = new.hits.iter().all(|h| h.was.is_some() || h.action == Mode::Logonly);
                if h.was.is_some() && h.action == Mode::ChallengeV2 && alone {
                    assert_eq!((c.action, c.converted), (Mode::Logonly, true));
                }
            }
        }
    }
}

struct Answers<'a> {
    of: &'a Asks,
    longer: bool,
    asked: Vec<String>,
}

impl Host for Answers<'_> {
    fn over(&mut self, id: u32, kind: &str) -> bool {
        self.asked.push(format!("over:{id}:{kind}"));
        self.of.over
    }

    fn wider(&mut self) -> Vec<Hit> {
        if !self.longer {
            return Vec::new();
        }
        self.of.wide.iter().map(Asks::found).collect()
    }

    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>) {
        self.asked.push("as_post".into());
        let of = |body: bool| self.of.posted.iter().filter(|h| h.body == body).map(Asks::found).collect();
        (of(false), of(true))
    }

    // the name tells where it was asked for
    fn file_name(&mut self, _: u32, at: usize) -> Option<Vec<u8>> {
        let at = if at > 0 { at.to_string() } else { String::new() };
        self.of.name.map(|n| [n.as_bytes(), at.as_bytes()].concat())
    }

    fn wordpress_media(&mut self) -> bool {
        self.of.media
    }
}

fn cfm() -> Option<String> {
    std::env::var("CFM_WAF_LUA").ok()
}

fn rules(cfm: &str) -> Value {
    let file = std::fs::read(format!("{cfm}/configs/cfm-waf.rules")).expect("CFM's rules file");
    let Value::Obj(top) = json::parse(&file, json::Limits::default()).unwrap() else {
        panic!("the rules file")
    };
    top.into_iter().find(|(k, _)| k == "rules").unwrap().1
}

/// The Lua's answers to a page or case a line.
fn ask(cfm: &str, node: &str, pages: &[Page], cases: &[Asks]) -> Vec<String> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let run = |i: usize| -> Vec<String> {
        let mut child = Command::new("luajit")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/judge_twin.lua"))
            .args([cfm, node])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("CFM_WAF_LUA is set but `luajit` does not run");
        let mut to = std::io::BufWriter::new(child.stdin.take().unwrap());
        let out = std::thread::scope(|s| {
            s.spawn(move || {
                for l in pages.iter().map(Page::lua).chain(cases.iter().skip(i).step_by(n).map(Asks::lua)) {
                    // it stops at an error, and says so on its own
                    if writeln!(to, "{l}").is_err() {
                        return;
                    }
                }
            });
            child.wait_with_output().unwrap()
        });
        assert!(out.status.success(), "judge_twin.lua failed on {cfm}");
        let mut lines: Vec<String> = String::from_utf8(out.stdout).unwrap().split('\n').map(str::to_string).collect();
        assert_eq!(lines.pop().as_deref(), Some(""));
        let of_cases = lines.split_off(pages.len());
        for (page, said) in pages.iter().zip(lines) {
            let names = names(page);
            let of = Node::default();
            let limits: Vec<String> = [501, 502, 512].iter().filter_map(|id| of.limit(*id)).map(|(s, n)| format!("{s}/{n}")).collect();
            let want = format!("panel={} webdisk={} limits={}", names.panel, names.webdisk, limits.join(","));
            assert_eq!(said, want, "{page:?}");
        }
        of_cases
    };
    let mut parts: Vec<_> = std::thread::scope(|s| {
        let all: Vec<_> = (0..n).map(|i| s.spawn(move || run(i))).collect();
        all.into_iter().map(|t| t.join().unwrap().into_iter()).collect()
    });
    let all: Vec<String> = (0..cases.len()).map(|i| parts[i % n].next().expect("an answer each")).collect();
    all
}

/// The rules that are judged otherwise since CFM's Lua went, each with a test of its own.
const OTHERWISE: &[u32] = &[];

/// The rules that the Lua knows, and judges as they are judged still.
fn known(cfm: &str) -> HashSet<u32> {
    let record = format!("{cfm}/edge-native/0021-waf-verdict/original/cfm_waf.lua");
    let lua = std::fs::read_to_string(record).or_else(|_| std::fs::read_to_string(format!("{cfm}/configs/lua/cfm_waf.lua")));
    let lua = lua.expect("CFM's check(), in its record or where it ran");
    // `  rule_<name> = <id>,`
    let ids = lua.lines().filter_map(|l| l.trim_start().strip_prefix("rule_")?.split_once('=')?.1.trim().split(',').next()?.parse().ok());
    let known: HashSet<u32> = ids.filter(|id| !OTHERWISE.contains(id)).collect();
    assert!(known.len() > 130, "RULE_IDS of CFM's cfm_waf.lua: {}", known.len());
    known
}

/// Does the Lua know every rule of this case?
fn comparable(cfm: &str) -> impl Fn(&Asks) -> bool + use<> {
    let known = known(cfm);
    move |c| {
        let hits = c.hits.iter().chain(&c.wide).map(|h| h.id);
        hits.chain(c.nr.iter().chain(&c.body_nr).copied()).all(|id| known.contains(&id))
    }
}

/// [`every`], without the rules that came since the Lua went: for cases made of many of them, few of which
/// could be compared otherwise.
fn every_known() -> Vec<One> {
    let mut all = every();
    if let Some(cfm) = cfm() {
        let known = known(&cfm);
        all.retain(|h| known.contains(&h.id));
    }
    all
}

/// What the Lua said, but for a client who has solved a challenge: since engine 25 a challenge of high risk behind a headline
/// that is let go refuses, which the Lua let go with it. The first that bans, or the first.
fn since(lua: &str, judge: &Judge) -> String {
    let mut parts: Vec<String> = lua.split('\u{2}').map(String::from).collect();
    let from = parts.iter().position(|p| p.starts_with("cleared ")).unwrap();
    if !parts[0].split(' ').nth(1).is_some_and(|a| a.starts_with("challenge")) {
        return lua.into();
    }
    let hits: Vec<(u32, String)> = parts[1..from].iter().filter_map(|h| {
        let [id, action, _, reason] = h.splitn(4, ' ').collect::<Vec<_>>()[..] else { panic!("{h}") };
        (action.starts_with("challenge") && high_risk(reason.as_bytes())).then(|| (id.parse().unwrap(), reason.into()))
    }).collect();
    let Some((id, reason)) = hits.iter().find(|h| !judge.held(h.0)).or(hits.first()) else {
        return lua.into();
    };
    // (the second of the four has high risk only logged)
    for i in [from, from + 2, from + 3] {
        if parts[i].split(' ').nth(2) == Some("logonly") {
            parts[i] = format!("cleared {id} block true {reason}");
        }
    }
    parts.join("\u{2}")
}

/// The cases the two differ on, in batches: a million lines are not kept at once.
fn differ(cfm: &str, node: &(&str, Node), judges: &[Judge], pages: &[Page], cases: impl Iterator<Item = Asks>) -> (usize, Vec<Vec<String>>) {
    let mut cases = cases.filter(comparable(cfm)).peekable();
    let (mut n, mut all) = (0, vec![Vec::new(); judges.len()]);
    while cases.peek().is_some() {
        let batch: Vec<Asks> = cases.by_ref().take(200_000).collect();
        n += batch.len();
        let lua = ask(cfm, node.0, pages, &batch);
        for (judge, bad) in judges.iter().zip(&mut all) {
            for (c, want) in batch.iter().zip(&lua) {
                let (got, want) = (c.judged(judge, &node.1, &pages[c.page]), &since(want, judge));
                if got != *want {
                    bad.push(format!("{:?}\n{}\n   lua   {}\n   judge {}", pages[c.page], c.lua(), show(want), show(&got)));
                }
            }
        }
    }
    (n, all)
}

fn show(s: &str) -> String {
    s.replace('\u{1}', " & ").replace('\u{2}', " | ")
}

fn same(what: &str, least: usize, cases: impl Iterator<Item = Asks>) {
    same_on(what, least, PAGES, cases);
}

fn same_on(what: &str, least: usize, pages: &[Page], cases: impl Iterator<Item = Asks>) {
    same_for(&("", Node::default()), what, least, pages, cases);
}

/// A node with every setting of its own, as judge_twin.lua has it.
fn other() -> (&'static str, Node) {
    let node = Node {
        default_ttl: 71,
        block_ttl: 72,
        login_ttl: 73,
        head_ttl: 74,
        no_ua_ttl: 75,
        multicall_ttl: 76,
        pingback_ttl: 77,
        xmlrpc_ttl: 78,
        bad_ua_min_score: 5,
        login_direct: Mode::Logonly,
        php_multipart: Mode::Challenge,
        jetpack: vec![([203, 0, 113, 0].into(), 24), ([10, 0, 0, 0].into(), 8)],
        modes: Default::default(),
        ..Node::default()
    };
    ("other", node)
}

/// As CFM names what a node sets for itself (its cfm_waf.lua hands each over by itself).
#[test]
fn a_nodes_settings_by_name() {
    let mut node = Node::default();
    let all = "default_ttl_sec=71 block_ttl_sec=72 auth_ttl_sec=73 auth_wp_login_head_ttl_sec=74 auth_wp_login_noua_ttl_sec=75 \
        auth_xmlrpc_multicall_ttl_sec=76 auth_xmlrpc_pingback_ttl_sec=77 xmlrpc_post_ttl_sec=78 bad_ua_min_score=5 \
        auth_burst_direct_mode=logonly php_file_body_multipart_mode=challenge xmlrpc_jetpack_nets=203.0.113.0/24,10.0.0.0/8";
    for (name, value) in all.split_whitespace().map(|s| s.split_once('=').unwrap()) {
        assert!(node.set(name, value), "{name}");
    }
    assert_eq!(format!("{node:?}"), format!("{:?}", other().1));
    for (name, value) in [("301", "disabled"), ("301", "logonly"), ("auth_window_sec", "1"), ("auth_burst_threshold", "2"),
        ("auth_wp_login_head_window_sec", "86400"), ("auth_wp_login_head_threshold", "4"), ("xmlrpc_post_window_sec", "5"),
        ("xmlrpc_post_threshold", "6"), ("xmlrpc_jetpack_nets", "")] {
        assert!(node.set(name, value), "{name}");
    }
    assert_eq!([501, 502, 512].map(|id| node.limit(id)), [Some((1, 2)), Some((86400, 4)), Some((5, 6))]);
    assert_eq!((node.modes[&301], node.jetpack.len()), (Mode::Logonly, 0));
    let before = format!("{node:?}");
    for (name, value) in [("301", "true"), ("301", ""), ("rule_sqli", "block"), ("", "1"), ("-1", "block"), ("auth_window_sec", "0"),
        ("auth_window_sec", "86401"), ("auth_window_sec", "2.5"), ("block_ttl_sec", "-1"), ("block_ttl_sec", "4294967296"),
        ("auth_burst_direct_mode", "off"), ("xmlrpc_jetpack_nets", "10.0.0.0/8,x"), ("xmlrpc_jetpack_nets", "10.0.0.0/33"),
        ("xmlrpc_jetpack_nets", "10.0.0.0"), ("body_scan_wide", "1")] {
        assert!(!node.set(name, value), "{name}={value}");
    }
    assert_eq!(format!("{node:?}"), before);
}

fn same_for(node: &(&str, Node), what: &str, least: usize, pages: &[Page], cases: impl Iterator<Item = Asks>) {
    let Some(cfm) = cfm() else { return };
    let judge = Judge::read(&rules(&cfm));
    assert_eq!(judge.problems(), &[] as &[String]);
    let (n, bad) = differ(&cfm, node, &[judge], pages, cases);
    println!("{what}: {n} cases, {} differ", bad[0].len());
    assert!(n >= least, "{what}: only {n} cases");
    assert!(bad[0].is_empty(), "{what}: {} of {n} differ:\n{}", bad[0].len(), bad[0].iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}

/// Its near hit and `nr=` cannot both be in a body's line.
fn possible(c: &Asks) -> bool {
    !c.hits.iter().any(|h| h.body && !h.past && c.body_nr.contains(&h.id))
}

const MODES: [&str; 6] = ["disabled", "logonly", "challenge", "challenge_v2", "challenge_click", "block"];

/// What a hit is tried with alone.
fn alone(h: &One) -> Vec<Asks> {
    let base = Asks { hits: vec![h.clone()], over: true, name: Some("A b.PhP5"), ..Asks::default() };
    let mut with = vec![
        base.clone(),
        Asks { over: false, name: None, ..base.clone() },
        Asks { media: true, name: Some("\u{1}x."), ..base.clone() },
        Asks { skip: vec![h.id], ..base.clone() },
        Asks { critical: true, ..base.clone() },
        Asks { critical: true, skip: vec![h.id], ..base.clone() },
    ];
    for m in MODES {
        with.push(Asks { modes: vec![(h.id, m)], ..base.clone() });
        with.push(Asks { modes: vec![(h.id, m)], skip: vec![h.id], ..base.clone() });
        with.push(Asks { modes: vec![(h.id, m)], critical: true, over: false, ..base.clone() });
    }
    with
}

#[test]
fn each_alone_on_every_page() {
    let all = every();
    let pages = 0..PAGES.len();
    let cases = pages.flat_map(|page| all.iter().flat_map(alone).map(move |c| Asks { page, ..c }));
    same("alone", 200_000, cases);
}

#[test]
fn every_pair() {
    let all = every();
    let pair = |page: usize, a: &One, b: &One| -> Vec<Asks> {
        let base = Asks { page, hits: vec![a.clone(), b.clone()], over: true, name: Some("a.php"), ..Asks::default() };
        let mut with = vec![base.clone()];
        if page == 0 {
            with.extend([
                Asks { skip: vec![a.id], ..base.clone() },
                Asks { skip: vec![b.id], ..base.clone() },
                Asks { modes: vec![(a.id, "disabled")], ..base.clone() },
                Asks { modes: vec![(b.id, "disabled")], ..base.clone() },
                Asks { critical: true, ..base.clone() },
            ]);
        }
        with
    };
    let cases = (0..PAIRED).flat_map(|page| {
        let all = &all;
        (0..all.len()).flat_map(move |i| {
            let others = all[i + 1..].iter().filter(move |b| (b.id, b.past) != (all[i].id, all[i].past));
            others.flat_map(move |b| pair(page, &all[i], b))
        })
    });
    same("pairs", 400_000, cases);
}

/// The rules that look at each other, or wait.
const NEAR: [u32; 41] = [
    201, 301, 304, 322, 328, 329, 333, 404, 410, 413, 415, 417, 418, 420, 426, 427, 428, 431, 437, 438, 439, 441, 444, 501, 502, 510,
    511, 512, 530, 531, 604, 605, 607, 613, 614, 10001, 10011, 10039, 10041, 10042, 10045,
];

fn any(g: &mut Gen, all: &[One], among: &[&One], most: usize) -> Asks {
    let mut c = Asks { page: g.next(PAGES.len()), over: g.next(2) == 0, media: g.next(4) == 0, ..Asks::default() };
    let mut have = BTreeSet::new();
    for _ in 0..1 + g.next(most) {
        let h = if g.next(8) == 0 { &all[g.next(all.len())] } else { among[g.next(among.len())] };
        if have.insert((h.id, h.past)) {
            c.hits.push(h.clone());
        }
    }
    let ids: Vec<u32> = c.hits.iter().map(|h| h.id).collect();
    // an exclude or a mode of one that hit, or of one that looks at it
    let some = |g: &mut Gen| if g.next(3) == 0 { NEAR[g.next(NEAR.len())] } else { ids[g.next(ids.len())] };
    for _ in 0..g.next(3) {
        c.skip.push(some(g));
    }
    for _ in 0..g.next(3) {
        let id = some(g);
        c.modes.retain(|(other, _)| *other != id);
        c.modes.push((id, MODES[g.next(6)]));
    }
    c.critical = g.next(10) == 0;
    c.name = [None, Some("a.php"), Some("x.tar.gz"), Some("none")][g.next(4)];
    let unread = |g: &mut Gen| -> Vec<u32> {
        let ids: BTreeSet<u32> = (0..g.next(4)).map(|_| all[g.next(all.len())].id).collect();
        ids.into_iter().collect()
    };
    c.nr = unread(g);
    c.body_nr = unread(g);
    if g.next(2) == 0 {
        let mut had = HashSet::new();
        c.wide = (0..g.next(12)).map(|_| all[g.next(all.len())].clone()).filter(|h| !h.body && had.insert(h.id)).collect();
    }
    if !possible(&c) {
        c.body_nr.clear();
    }
    c
}

fn number(name: &str, of: usize) -> usize {
    std::env::var(name).ok().map_or(of, |n| n.parse().unwrap())
}

fn at_random(seed: u64, n: usize, most: usize) -> impl Iterator<Item = Asks> {
    let all: &'static [One] = every_known().leak();
    let near: &'static [&One] = all.iter().filter(|h| NEAR.contains(&h.id)).collect::<Vec<_>>().leak();
    let mut g = Gen(seed);
    (0..n).map(move |_| any(&mut g, all, near, most))
}

/// `CFM_JUDGE_N` asks for more, `CFM_JUDGE_ROUND` for others.
#[test]
fn a_few_at_random() {
    let n = number("CFM_JUDGE_N", 300_000);
    let round = number("CFM_JUDGE_ROUND", 0) as u64;
    same("at random, a few", n, at_random(0x9e37_79b9 + round, n, 4));
    same("at random, many", n / 3, at_random(0x1234_5678 + round, n / 3, 14));
}

/// Another node: every setting its own.
#[test]
fn a_node_of_its_own() {
    let all = every_known();
    let cases = (0..PAGES.len()).flat_map(|page| {
        all.iter().flat_map(move |h| {
            let base = Asks { page, hits: vec![h.clone()], over: true, name: Some("a.php"), ..Asks::default() };
            let click = Asks { modes: vec![(h.id, "challenge_click")], ..base.clone() };
            [base.clone(), Asks { modes: vec![(h.id, "block")], ..base }, click]
        })
    });
    same_for(&other(), "another node", 50_000, PAGES, cases);
    let n = number("CFM_JUDGE_N", 300_000) / 3;
    same_for(&other(), "another node, at random", n, PAGES, at_random(0x7777_1111 + number("CFM_JUDGE_ROUND", 0) as u64, n, 5));
}

/// Who 614 speaks for: every rule, on a request and on a body, here and there; and what it
/// says next to a hit of each that a client who solved a challenge is refused for.
#[test]
fn what_could_not_be_said() {
    let all = every_known();
    let ids: BTreeSet<u32> = all.iter().map(|h| h.id).collect();
    let mut cases = Vec::new();
    for id in ids {
        let named: &'static str = id.to_string().leak();
        for body in [false, true] {
            let h = One { id: 614, tag: "BUDGET", value: named.as_bytes(), number: 1, body, key: body.then_some(named), past: false };
            for page in [0, 1, 15] {
                let base = Asks { page, hits: vec![h.clone()], ..Asks::default() };
                cases.extend([
                    base.clone(),
                    Asks { skip: vec![id], ..base.clone() },
                    Asks { critical: true, ..base.clone() },
                    Asks { modes: vec![(id, "disabled")], ..base.clone() },
                    Asks { modes: vec![(id, "logonly")], ..base },
                ]);
            }
        }
    }
    let speaks = One { id: 614, tag: "BUDGET", value: b"301", number: 1, body: false, key: None, past: false };
    for h in all.iter().filter(|h| h.id != 614) {
        for modes in [vec![(h.id, "challenge")], vec![(614, "challenge_click")], vec![(614, "block")]] {
            cases.push(Asks { hits: vec![h.clone(), speaks.clone()], over: true, modes, ..Asks::default() });
        }
    }
    same("614", 5_000, cases.into_iter());
}

/// What this engine does not know of a rule costs that rule, or its place, and is said.
#[test]
fn a_rule_that_is_not_understood() {
    let file = |more: &str| {
        let all = format!(
            r#"[{{"id": 301, "mode": "block", "tags": ["WAF_SQLI"], "cfm": {{"pos": 5, "say": "WAF_SQLI"}}}},
                {{"id": 302, "mode": "block", "hold": true, "tags": ["WAF_XSS"]}}{more}]"#
        );
        Judge::read(&json::parse(all.as_bytes(), json::Limits::default()).unwrap())
    };
    let order = |j: &Judge| j.order().collect::<Vec<_>>();
    // without a place: the last of those that ban, or of all that may block
    let plain = [(5, 301), (8999, 302)];
    assert_eq!((order(&file("")), file("").problems().len()), (plain.to_vec(), 0));
    for (rule, place, problem) in [
        (r#"{"id": 9, "mode": "tarpit", "tags": ["WAF_X"]}"#, None, ""),
        (r#"{"id": 9, "mode": "tarpit", "tags": ["WAF_X"], "cfm": {}}"#, None, "rule 9: no id, no mode this engine knows, or no family"),
        (r#"{"id": 9, "mode": "tarpit", "tags": ["WAF_X"], "engine_min": 9999}"#, None, ""),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "cfm": {"pos": 7, "not_for": 1}, "engine_min": 9999}"#, Some(7), ""),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "cfm": {"pos": 7, "not_for": 1}}"#, Some(7), "rule 9: cfm.not_for: not in this engine"),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "cfm": {"pos": 5}}"#, Some(5), "rule 9: cfm.pos: 5 is rule 301's"),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "cfm": {"pos": 0}}"#, Some(4999), "rule 9: cfm.pos: not in this engine"),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "cfm": 1}"#, Some(4999), "rule 9: cfm: expected an object"),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "cfm": {"say": "WAF_CVE:X"}}"#, Some(4999), "rule 9: cfm.say: not of its family WAF_X"),
        (r#"{"id": 9, "mode": "block", "tags": ["WAF_X"], "modes": {"A": 1}, "cfm": {}}"#, Some(4999), "rule 9: modes.A"),
        (r#"{"id": 302, "mode": "block", "tags": ["WAF_X"], "cfm": {}}"#, None, "rule 302: twice"),
        ("7", None, "a rule: expected an object"),
    ] {
        let j = file(&format!(", {rule}"));
        let mut want = plain.to_vec();
        want.extend(place.map(|p| (p, 9)));
        want.sort_unstable();
        assert_eq!(order(&j), want, "{rule}");
        assert_eq!(j.problems().join("; "), problem, "{rule}");
    }
    assert!(Judge::read(&Value::Null).order().next().is_none());
}

/// A body's hits come as `$cfm_waf_hits` has them: read back, they are what the engine found.
#[test]
fn a_line_is_read_back() {
    use cfm_waf::judge::Line;
    let read = |l: &str| Line::read(l.as_bytes(), "0123456789ab");
    let l = read("v=1 set=0123456789ab done=1 nr=402,403 401:UPLOAD_FNAME_PHP;t=part;k=a%5B0%5D;o=7;past=0 426:X;t=raw;o=0;past=1 426:Y;t=raw;o=1;past=0").unwrap();
    assert_eq!(l.nr, [402, 403]);
    let of = |h: &Hit| (h.id, h.tag.clone(), h.key.clone(), h.offset, h.past);
    let want = [(401, "UPLOAD_FNAME_PHP", Some(b"a[0]".to_vec()), 7, false), (426, "X", None, 0, true), (426, "Y", None, 1, false)];
    assert_eq!(l.hits.iter().map(of).collect::<Vec<_>>(), want.map(|(id, tag, key, at, past)| (id, tag.to_string(), key, at, past)));
    assert!(read("v=1 set=0123456789ab done=1").unwrap().hits.is_empty());
    for bad in [
        "",
        "v=1 set=0123456789ab done=0",
        "v=1 set=0123456789ac done=1",
        "v=2 set=0123456789ab done=1",
        "v=1 set=0123456789ab done=1 ",
        "v=1 set=0123456789ab done=1 nr=",
        "v=1 set=0123456789ab done=1 nr=1,1",
        "v=1 set=0123456789ab done=1 401:A;t=raw;o=0;past=0 nr=1",
        "v=1 set=0123456789ab done=1 nr=401 401:A;t=raw;o=0;past=0",
        "v=1 set=0123456789ab done=1 401:A;t=raw;o=0;past=0 401:B;t=raw;o=0;past=0",
        "v=1 set=0123456789ab done=1 401:A;t=raw;o=0;past=2",
        "v=1 set=0123456789ab done=1 401:A;t=raw;o=0;past=0;x=1",
        "v=1 set=0123456789ab done=1 401:A;t=raw;k=%4;o=0;past=0",
        "v=1 set=0123456789ab done=1 401:A;t=raw;past=0",
        "v=1 set=0123456789ab done=1 401:;t=raw;o=0;past=0",
        "v=1 set=0123456789ab done=1 -1:A;t=raw;o=0;past=0",
    ] {
        assert!(read(bad).is_none(), "{bad}");
    }
    // a real one, by the engine itself
    let Some(cfm) = cfm() else { return };
    let set = cfm_waf::RuleSet::load(&std::fs::read(format!("{cfm}/configs/cfm-waf.rules")).unwrap());
    assert_eq!((set.judge.problems(), set.judge.order().count()), (&[][..], set.loaded()));
    assert!(!set.summary().contains("judge="), "{}", set.summary());
    let raw = b"<?php system($_GET['c']);";
    let headers = [(&b"content-type"[..], &b"text/plain"[..])];
    let line = set.line(&cfm_waf::Request {
        method: b"POST",
        headers: &headers,
        raw,
        body_len: raw.len() as u64,
        body: cfm_waf::Body::Other,
        body_status: cfm_waf::BodyStatus::Ok,
        whole: None,
    });
    let l = Line::read(line.as_bytes(), &set.set_id()).unwrap_or_else(|| panic!("{line}"));
    assert!(l.hits.iter().any(|h| h.id == 416), "{line}");
}

/// Hostile headers: its time grows with them, not with their square.
#[test]
fn many_headers() {
    let time = |n: usize| {
        let names: Vec<String> = (0..n).map(|i| format!("{}{i}-signature", "x".repeat(500))).collect();
        let headers: Vec<(&[u8], &[u8])> = names.iter().map(|n| (n.as_bytes(), &b""[..])).collect();
        let asked = Asked { method: b"POST", uri: Some(b"/x"), body: Some(b"x"), headers: &headers, ..Asked::default() };
        let rules = r#"[{"id": 330, "mode": "block", "tags": ["WAF_XSS_BODY"], "phase": "request"}]"#;
        let judge = Judge::read(&json::parse(rules.as_bytes(), json::Limits::default()).unwrap());
        let hit = Asks::found(&One { id: 330, tag: "X", value: b"", number: 0, body: false, key: None, past: false });
        let (site, node) = (Site::default(), Node::default());
        let of = Asks::default();
        let case = Case {
            asked: &asked,
            names: Names::default(),
            request: &[hit],
            request_nr: &[],
            body: &[],
            body_nr: &[],
            site: &site,
            critical_only: false,
            node: &node,
        };
        let started = std::time::Instant::now();
        for _ in 0..5 {
            assert_eq!(judge.judge(&case, &mut Answers { of: &of, longer: false, asked: Vec::new() }).hits.len(), 1);
        }
        started.elapsed()
    };
    // (the least of some: the other tests run meanwhile, and one that waited for its turn says nothing)
    let least = |n| (0..20).map(|_| time(n)).min().unwrap();
    let (few, many) = (least(200), least(1600));
    // eight times as many: 64 times as long, if each looked through all
    assert!(many < few * 30, "{few:?} {many:?}");
}

/// What a page is made of, for the rules that look at it.
#[test]
fn pages_made_of_pieces() {
    const PATH: &[&str] = &[
        "/", "//", "/.", "/..", "/x", "/wp-admin/", "/WP-Admin/", "admin-ajax.php", "admin-post.php", "update.php", "/wp-json/code-snippets/",
        "/wp-json/string-locator/", "/remote.php", "/administrator/", "/site_admin/", "/cpsess", "12", "/3rdparty/roundcube/", "/get", "backup", "/xmlrpc.php",
        "option=com_a", "%2e",
    ];
    const QUERY: &[&str] = &[
        "&", "action=upload-plugin", "ACTION=upload-theme", "-", "a", "_action=upload", "option=com_", "content", "_", "task=asset.upload", "?", "x=1", "\0",
    ];
    const HOST: &[&str] = &["shop.example", "a.shop.example", "a.b.co.test", "b.co.test", "co.test", "x", "[::1]", "SHOP.example.", "cpanel.example.com", "webdisk.example.com", "."];
    const URL: &[&str] = &["https://", "ht+tp://", "://", "1http://", "u@", "u@v@", ":443", ":", "/", "?", "#", " ", "]", "\x0b"];
    const COOKIE: &[&str] = &["", "a=b", "wordpress_logged_in_1=a", "WORDPRESS_LOGGED_IN_=", "wordpress_logged_in"];
    const TYPE: &[&str] = &["multipart/form-data", "multipart/", "application/x-www-form-urlencoded", "json", "/json", "xml", "+xml", "text/", ";", ",", " ", "\x0b", "Application/Octet-Stream", "image/png"];
    const NAME: &[&str] = &["x-", "token", "csrf", "xsrf", "-", "api", "key", "signature", "auth", "Token", "authorization"];
    const CLIENT: &[&str] = &["192.0.64.0", "192.0.127.255", "192.0.128.0", "195.234.111.9", "::ffff:122.248.245.244", "122.248.245.245", "2001:db8::1", ""];
    fn some(g: &mut Gen, of: &[&str], most: usize) -> String {
        (0..g.next(most + 1)).map(|_| of[g.next(of.len())]).collect()
    }
    fn keep(s: String) -> &'static str {
        s.leak()
    }
    let pages = number("CFM_JUDGE_PAGES", 6_000);
    let mut g = Gen(0x5151_2323 + number("CFM_JUDGE_ROUND", 0) as u64);
    let pages: Vec<Page> = (0..pages)
        .map(|_| {
            let host = HOST[g.next(HOST.len())];
            let mut headers: Vec<(&str, &str)> = Vec::new();
            if g.next(5) > 0 {
                headers.push(("content-type", keep(some(&mut g, TYPE, 3))));
            }
            for name in ["referer", "origin"] {
                if g.next(3) == 0 {
                    let url = some(&mut g, URL, 2) + HOST[g.next(HOST.len())] + &some(&mut g, URL, 2);
                    headers.push((name, keep(url)));
                }
            }
            if g.next(4) == 0 {
                headers.push(("host", keep(HOST[g.next(HOST.len())].to_string() + &some(&mut g, URL, 1))));
            }
            // a second line of a name, and an empty first one
            if g.next(6) == 0 && !headers.is_empty() {
                let (n, v) = headers[g.next(headers.len())];
                headers.insert(0, (n, ["", " ", v][g.next(3)]));
            }
            if g.next(4) == 0 {
                headers.push(("sec-fetch-site", ["same-origin", "same-site", "cross-site"][g.next(3)]));
            }
            if g.next(3) == 0 {
                headers.push((keep(format!("x{}", some(&mut g, NAME, 4))), ["", "v", " "][g.next(3)]));
            }
            Page {
                method: ["POST", "PUT", "PATCH", "GET", "post"][g.next(5)],
                raw: keep(format!("/{}?{}", some(&mut g, PATH, 4).trim_start_matches('/'), some(&mut g, QUERY, 5))),
                host,
                cookie: COOKIE[g.next(COOKIE.len())],
                headers: headers.leak(),
                body: [0, 3, 3, 3, 9000][g.next(5)],
                unread: g.next(9) == 0,
                client: CLIENT[g.next(CLIENT.len())],
                peer: ["", "192.0.64.0", "198.51.100.7"][g.next(3)],
            }
        })
        .collect();
    let all = every();
    // one hit of each rule that looks at the page, a case each: a block would hide the next
    let looks = [104, 201, 330, 402, 404, 414, 415, 416, 427, 428, 437, 438, 444, 447, 501, 511, 701];
    let cases = (0..pages.len()).flat_map(|page| {
        all.iter().filter(|h| looks.contains(&h.id)).map(move |h| Asks {
            page,
            hits: vec![h.clone()],
            wide: vec![One { id: 301, tag: "SQLI", value: b"", number: 0, body: false, key: None, past: false }],
            over: true,
            ..Asks::default()
        })
    });
    same_on("made pages", 100_000, &pages, cases);
}

fn field<'v>(rule: &'v mut Value, key: &str) -> &'v mut Value {
    let Value::Obj(m) = rule else { panic!("a rule") };
    let i = m.iter().position(|(k, _)| k == key).unwrap_or_else(|| {
        m.push((key.to_string(), Value::Null));
        m.len() - 1
    });
    &mut m[i].1
}

fn rule(rules: &mut Value, id: i64) -> &mut Value {
    let Value::Arr(l) = rules else { panic!("the rules") };
    l.iter_mut().find(|r| matches!(r, Value::Obj(m) if m.contains(&("id".to_string(), Value::Int(id))))).expect("the rule")
}

/// Would the comparison see a mistake? Each of these is a slip in the rules file that would
/// ban a visitor, let an attacker go without a ban, or say something else in the log.
#[test]
fn a_planted_mistake_is_found() {
    let Some(cfm) = cfm() else { return };
    let good = rules(&cfm);
    let mut planted: Vec<(String, Judge)> = Vec::new();
    let mut plant = |what: &str, change: &dyn Fn(&mut Value)| {
        let mut bad = good.clone();
        change(&mut bad);
        let judge = Judge::read(&bad);
        assert_eq!(judge.problems(), &[] as &[String], "{what}");
        planted.push((what.to_string(), judge));
    };
    // not one of the late rules: a block of theirs stands behind the bans as it is
    for id in [202, 310, 321, 404, 10038] {
        plant(&format!("{id} not held"), &|r| *field(rule(r, id), "hold") = Value::Bool(false));
    }
    plant("301 held", &|r| *field(rule(r, 301), "hold") = Value::Bool(true));
    for (a, b) in [(301, 302), (440, 319), (10021, 10024), (612, 613), (445, 447), (334, 335)] {
        plant(&format!("{a} and {b} in each other's place"), &|r| {
            let of = field(field(rule(r, a), "cfm"), "pos").clone();
            let other = std::mem::replace(field(field(rule(r, b), "cfm"), "pos"), of);
            *field(field(rule(r, a), "cfm"), "pos") = other;
        });
    }
    for id in [402, 417, 446] {
        plant(&format!("{id} on an installer's page"), &|r| {
            let Value::Obj(c) = field(rule(r, id), "cfm") else { panic!() };
            c.retain(|(k, _)| k != "not_on");
        });
    }
    plant("405 not on an installer's page", &|r| *field(field(rule(r, 405), "cfm"), "not_on") = Value::Str("installer".into()));
    plant("328's words", &|r| *field(field(rule(r, 328), "cfm"), "say") = Value::Str("WAF_CVE:{tag}".into()));
    plant("one tag's mode", &|r| *field(rule(r, 702), "modes") = Value::Null);
    let all = every();
    let pages = [0, 1, 18];
    let single = pages.iter().flat_map(|page| all.iter().map(move |h| Asks { page: *page, hits: vec![h.clone()], ..Asks::default() }));
    let firsts: Vec<&One> = {
        let mut had = HashSet::new();
        all.iter().filter(|h| had.insert((h.id, h.past))).collect()
    };
    let pairs = (0..firsts.len()).flat_map(|i| {
        let firsts = &firsts;
        firsts[i + 1..].iter().filter(move |b| b.id != firsts[i].id).map(move |b| Asks { hits: vec![firsts[i].clone(), (*b).clone()], ..Asks::default() })
    });
    let (names, judges): (Vec<String>, Vec<Judge>) = planted.into_iter().unzip();
    let (_, bad) = differ(&cfm, &("", Node::default()), &judges, PAGES, single.chain(pairs));
    let missed: Vec<&String> = names.iter().zip(&bad).filter(|(_, b)| b.is_empty()).map(|(n, _)| n).collect();
    assert!(missed.is_empty(), "nothing shows these: {missed:?}");
}

/// Who is banned is the headline's: a rule whose block bans never stands behind one whose
/// block does not.
#[test]
fn a_ban_is_never_behind_a_held_block() {
    let Some(cfm) = cfm() else { return };
    let rules = rules(&cfm);
    let judge = Judge::read(&rules);
    let Value::Arr(list) = &rules else { panic!() };
    let get = |r: &Value, key: &str| {
        let Value::Obj(m) = r else { panic!() };
        m.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    // CFM bans for neither of these: WAF_TRAVERSAL is held as a family, and 201's has no rule
    // that blocks as it ships
    let held: HashSet<i64> = list
        .iter()
        .filter(|r| get(r, "hold") == Some(Value::Bool(true)) || matches!(get(r, "tags"), Some(Value::Arr(l)) if l.contains(&Value::Str("WAF_TRAVERSAL".into()))))
        .filter_map(|r| if let Some(Value::Int(id)) = get(r, "id") { Some(id) } else { None })
        .chain([201])
        .collect();
    // one request has not both: each looks for a login's cookie, one that it is there. And
    // the call that WordPress makes itself is 511's, not one of the many that 512 counts.
    let apart = [(10018, 10020), (10019, 10020), (329, 333), (512, 511)];
    let heads = |c: &Asks| -> Vec<String> { c.judged(&judge, &Node::default(), &PAGES[0]).split('\u{2}').map(str::to_string).collect() };
    let blocks: Vec<One> = every()
        .into_iter()
        .filter(|h| heads(&Asks { hits: vec![h.clone()], over: true, ..Asks::default() })[0].split(' ').nth(1) == Some("block"))
        .collect();
    let (held, bans): (Vec<&One>, Vec<&One>) = blocks.iter().partition(|h| held.contains(&i64::from(h.id)));
    assert!(held.len() > 40 && bans.len() > 60, "{} {}", held.len(), bans.len());
    let mut behind = BTreeSet::new();
    for b in &bans {
        for h in &held {
            let said = heads(&Asks { hits: vec![(*b).clone(), (*h).clone()], over: true, ..Asks::default() });
            if !said[0].starts_with(&format!("{} ", b.id)) && !apart.contains(&(b.id, h.id)) {
                behind.insert((b.id, h.id, said[0].clone()));
            }
        }
    }
    assert!(behind.is_empty(), "{behind:?}");
}

/// What only logs and is to be read next to a block stands from [`LAST`] on: before it a block ends the look at the
/// rules. An upload through a known shell is 410's 403, and which program it was is what 450 is there to say.
#[test]
fn a_new_rule_is_logged_next_to_a_block() {
    let Some(cfm) = cfm() else { return };
    let judge = Judge::read(&rules(&cfm));
    let one = |id: u32, tag: &'static str, body: bool| One { id, tag, value: b"", number: 0, body, key: None, past: false };
    for (block, body) in [(401, true), (402, true), (410, false), (413, false)] {
        for (id, tag, in_body) in [(449, "COUNT", false), (450, "NAME_PY", true), (451, "SCRIPT", false)] {
            let c = Asks { hits: vec![one(id, tag, in_body), one(block, "X", body)], over: true, ..Asks::default() };
            let said = c.judged(&judge, &Node::default(), &PAGES[0]);
            let head = said.split('\u{2}').next().unwrap();
            assert!(head.starts_with(&format!("{block} block")), "{block} {id}: {said:?}");
            assert!(said.contains(&id.to_string()), "{block} {id}: {said:?}");
        }
    }
}

/// The families that a site's owner cannot switch off are CFM's daemon's too: it refuses to exclude them.
#[test]
fn the_kept_families_are_the_daemons() {
    let Some(cfm) = cfm() else { return };
    let go = std::fs::read_to_string(format!("{cfm}/internal/webdetector/waf_exclude_tenant.go")).expect("CFM's list");
    let list = go.split_once("var wafTenantKeptFamilies = map[string]struct{}{").expect("the list").1.split_once("\n}").unwrap().0;
    let theirs: BTreeSet<&str> = list.split('"').skip(1).step_by(2).collect();
    assert_eq!(theirs, cfm_waf::judge::KEPT_FAMILIES.into_iter().collect());
}

/// The tags of a rule's legs.
fn tags(v: &Value, to: &mut Vec<String>) {
    match v {
        Value::Obj(m) => {
            for (k, v) in m {
                match v {
                    Value::Str(s) if k == "tag" => to.push(s.clone()),
                    _ => tags(v, to),
                }
            }
        }
        Value::Arr(l) => l.iter().for_each(|v| tags(v, to)),
        _ => {}
    }
}

/// Rule 448: what the others would say of a body that no POST sent goes into one line for the log, and
/// changes nothing else.
#[test]
fn a_body_of_another_method() {
    let rule = |id: u32, mode: &str, family: &str| {
        let phase = if id == 404 { "body" } else { "request" };
        format!(r#"{{"id": {id}, "mode": "{mode}", "phase": "{phase}", "tags": ["{family}"], "cfm": {{"pos": {id}}}}}"#)
    };
    let file = [
        rule(104, "block", "WAF_SECRET_FILE"), rule(302, "challenge_v2", "WAF_XSS"), rule(301, "block", "WAF_SQLI"), rule(404, "block", "WAF_PHP_WEBSHELL_BODY"),
        rule(448, "logonly", "WAF_BODY_METHOD"), rule(501, "challenge_v2", "WAF_AUTH_BURST"), rule(601, "disabled", "WAF_X"), rule(614, "challenge_v2", "WAF_UNREAD"),
    ];
    let judge = Judge::read(&json::parse(format!("[{}]", file.join(",")).as_bytes(), json::Limits::default()).unwrap());
    let one = |id: u32, tag: &'static str, body: bool| One { id, tag, value: b"", number: 7, body, key: None, past: false };
    let ask = |c: Asks| {
        let hits: Vec<Hit> = c.hits.iter().map(Asks::found).collect();
        let node = Node { modes: c.modes.iter().map(|(id, m)| (*id, Mode::of(m).unwrap())).collect(), ..Node::default() };
        let case = Case {
            asked: &Asked { method: b"DELETE", other_body: Some(b"1234567"), ..Asked::default() },
            names: Names::default(),
            request: &hits,
            request_nr: &[],
            body: &[],
            body_nr: &[],
            site: &Site::read(&c.skip),
            critical_only: c.critical,
            node: &node,
        };
        let mut host = Answers { of: &c, longer: false, asked: Vec::new() };
        let v = judge.judge(&case, &mut host);
        let hits: Vec<String> = v.hits.iter().map(|h| format!("{}/{}/{}", h.id, h.action.name(), String::from_utf8_lossy(&h.reason))).collect();
        let notes: Vec<String> = v.evidence.iter().map(|(id, n)| format!("{id}:{}", String::from_utf8_lossy(n))).collect();
        (hits.join(" "), notes.join(" "), host.asked.contains(&"as_post".to_string()))
    };
    let it = one(448, "DELETE", false);
    let posted = vec![one(404, "PHP", true), one(301, "UNION", false), one(501, "WP", false), one(614, "BUDGET", false), one(448, "OTHER", false), one(601, "X", false)];
    let base = Asks { hits: vec![it.clone()], posted, ..Asks::default() };
    let said = |hits: &str, notes: &str| (hits.to_string(), notes.to_string(), true);
    assert_eq!(ask(base.clone()), said("448/logonly/WAF_BODY_METHOD:DELETE:301,404", "448:method=DELETE as_post=301:UNION,404:PHP len=7"));
    // nothing that has been said, nor what is excluded
    let with = |id| Asks { hits: vec![one(id, "X", false), it.clone()], critical: false, ..base.clone() };
    assert_eq!(ask(with(302)).0, "302/challenge_v2/WAF_XSS:X 448/logonly/WAF_BODY_METHOD:DELETE:301,404");
    assert_eq!(ask(Asks { posted: vec![one(302, "X", false)], ..with(302) }), said("302/challenge_v2/WAF_XSS:X", ""));
    assert_eq!(ask(Asks { skip: vec![404], ..base.clone() }).0, "448/logonly/WAF_BODY_METHOD:DELETE:301");
    assert_eq!(ask(Asks { posted: Vec::new(), ..base.clone() }), said("", ""));
    // it is not even asked where that could change nothing
    let quiet = |hits: &str| (hits.to_string(), String::new(), false);
    assert_eq!(ask(with(104)), quiet("104/block/WAF_SECRET_FILE:X"));
    assert_eq!(ask(Asks { hits: vec![one(302, "X", false)], ..base.clone() }), quiet("302/challenge_v2/WAF_XSS:X"));
    for c in [Asks { critical: true, ..base.clone() }, Asks { skip: vec![448], ..base.clone() }, Asks { modes: vec![(448, "disabled")], ..base.clone() }] {
        assert_eq!(ask(c), quiet(""));
    }
}

/// What a site that sets a rule's mode gets, in words. (Every pair of rules and every page: `with_modes_of_its_own`.)
#[test]
fn a_site_of_its_own() {
    let rule = |id: u32, mode: &str, family: &str, more: &str| {
        format!(r#"{{"id": {id}, "mode": "{mode}", "phase": "request", "tags": ["{family}"], "cfm": {{"pos": {id}}}{more}}}"#)
    };
    let file = [
        rule(104, "block", "WAF_SECRET_FILE", ""),
        rule(301, "block", "WAF_SQLI", ""),
        rule(302, "challenge_v2", "WAF_XSS", r#", "modes": {"SURE": "block", "SOFT": "logonly"}"#),
        rule(321, "challenge_v2", "WAF_RCE", r#", "hold": true"#),
        rule(322, "challenge_v2", "WAF_RCE", ""),
        rule(323, "challenge_v2", "WAF_RCE", ""),
        rule(329, "block", "WAF_PHP_OBJECT", ""),
        rule(333, "block", "WAF_PHP_OBJECT", r#", "hold": true"#),
        rule(501, "challenge_v2", "WAF_AUTH_BURST", ""),
        rule(530, "challenge_v2", "WAF_CRAWL", ""),
        rule(531, "challenge_v2", "WAF_CRAWL", ""),
        rule(604, "challenge_v2", "WAF_HDR", ""),
        rule(612, "logonly", "WAF_FETCH_METADATA", ""),
        rule(613, "block", "WAF_HDR", ""),
        rule(614, "challenge_v2", "WAF_UNREAD", ""),
        rule(701, "disabled", "WAF_SSRF", ""),
    ];
    let judge = Judge::read(&json::parse(format!("[{}]", file.join(",")).as_bytes(), json::Limits::default()).unwrap());
    let ask = |hits: &[(u32, &'static str)], set: &[(u32, Mode)]| {
        let hits: Vec<Hit> = hits.iter().map(|(id, tag)| Asks::found(&One { id: *id, tag, value: b"104", number: 1, body: false, key: None, past: false })).collect();
        let site = Site::read(&set.iter().map(|(id, m)| Site::entry(*id, *m)).collect::<Vec<_>>());
        let case = Case {
            asked: &Asked { client: Some(b"203.0.113.5"), peer: Some(b"203.0.113.5"), ..Asked::default() },
            names: Names::default(),
            request: &hits,
            request_nr: &[104],
            body: &[],
            body_nr: &[],
            site: &site,
            critical_only: false,
            node: &Node::default(),
        };
        let of = Asks { over: true, ..Asks::default() };
        let v = judge.judge(&case, &mut Answers { of: &of, longer: false, asked: Vec::new() });
        let cleared = judge.cleared(&v, After { challenge: Mode::Logonly, high_risk: Mode::Block });
        let one = |h: &Recorded| format!("{}:{}{}", h.id, h.action.name(), h.was.map_or(String::new(), |w| format!("<{}", w.name())));
        let hits: Vec<String> = v.hits.iter().map(one).collect();
        let head = v.headline().map_or(0, |h| h.id);
        format!("{} | {head}, then {}", hits.join(" "), cleared.map_or("-".into(), |c| format!("{}:{}", v.hits[c.head].id, c.action.name())))
    };
    use Mode::{Block, ChallengeClick, ChallengeV2, Disabled, Logonly};
    // it logs, and says what it would have done; the others go on
    assert_eq!(ask(&[(104, "X"), (302, "X")], &[(104, Logonly)]), "104:logonly<block 302:challenge_v2 | 302, then 302:logonly");
    // a challenge of the site's is over once it is solved, of a family of high risk too
    assert_eq!(ask(&[(322, "X")], &[]), "322:challenge_v2 | 322, then 322:block");
    assert_eq!(ask(&[(322, "X")], &[(322, ChallengeV2)]), "322:challenge_v2<challenge_v2 | 322, then 322:logonly");
    assert_eq!(ask(&[(302, "X"), (322, "X")], &[(302, ChallengeClick)]), "302:challenge_click<challenge_v2 322:challenge_v2 | 302, then 322:block");
    // the mode it has already changes nothing for who solved a challenge
    let two = [(302, "X"), (322, "X")];
    assert_eq!(ask(&two, &[]), "302:challenge_v2 322:challenge_v2 | 302, then 322:block");
    assert_eq!(ask(&two, &[(302, ChallengeV2)]), "302:challenge_v2<challenge_v2 322:challenge_v2 | 302, then 322:block");
    // the one of high risk behind it is the site's to let go
    assert_eq!(ask(&two, &[(322, ChallengeV2)]), "302:challenge_v2 322:challenge_v2<challenge_v2 | 302, then 302:logonly");
    assert_eq!(ask(&two, &[(322, Logonly)]), "302:challenge_v2 322:logonly<challenge_v2 | 302, then 302:logonly");
    // one that bans is what a refusal is for, before one whose ban is held
    assert_eq!(ask(&[(302, "X"), (321, "X"), (322, "X")], &[]).split_once(" | ").unwrap().1, "302, then 322:block");
    assert_eq!(ask(&[(302, "X"), (321, "X")], &[]).split_once(" | ").unwrap().1, "302, then 321:block");
    // one of high risk that is let go here hides no other
    let two = [(322, "X"), (323, "X")];
    assert_eq!(ask(&two, &[]), "322:challenge_v2 323:challenge_v2 | 322, then 322:block");
    for (mode, name) in [(ChallengeV2, "challenge_v2"), (ChallengeClick, "challenge_click")] {
        assert_eq!(ask(&two, &[(322, mode)]), format!("322:{name}<challenge_v2 323:challenge_v2 | 322, then 323:block"));
    }
    // nor does 614, which stands behind a challenge of high risk
    assert_eq!(ask(&[(322, "X"), (612, "X"), (614, "BUDGET")], &[(612, ChallengeClick)]).split_once(" | ").unwrap().1, "612, then 322:block");
    // nor does it let 614 go past one of high risk
    let node = |modes: &[(u32, Mode)]| ask(&[(104, "X"), (322, "X"), (614, "BUDGET")], modes).split_once(" | ").unwrap().1.to_string();
    assert_eq!(node(&[(104, ChallengeV2)]), "104, then 322:block");
    // 530 speaks for 531 too, but not where it only logs
    let both = [(530, "NO_REFERER"), (531, "NO_REFERER")];
    assert_eq!(ask(&both, &[]), "530:challenge_v2 | 530, then 530:logonly");
    assert_eq!(ask(&both, &[(530, Logonly)]), "530:logonly<challenge_v2 531:challenge_v2 | 531, then 531:logonly");
    assert_eq!(ask(&both, &[(530, Disabled)]), "531:challenge_v2 | 531, then 531:logonly");
    // but what would have headed it without the site's is what it was, as where the site's rule does less
    assert_eq!(ask(&[(612, "X"), (322, "X")], &[(612, ChallengeClick)]), "322:challenge_v2 612:challenge_click<logonly | 612, then 322:block");
    assert_eq!(ask(&[(104, "X"), (322, "X")], &[(104, ChallengeV2)]), "104:challenge_v2<block 322:challenge_v2 | 104, then 322:block");
    // a refusal of the site's, behind one that bans
    assert_eq!(ask(&[(302, "X")], &[(302, Block)]), "302:block<challenge_v2 | 302, then 302:block");
    assert_eq!(ask(&[(302, "X"), (104, "X")], &[(302, Block)]), "104:block | 104, then 104:block");
    assert_eq!(ask(&[(612, "X"), (322, "X")], &[(612, Block)]), "322:challenge_v2 612:block<logonly | 612, then 322:block");
    // the most a rule does there, whatever a tag of it does; a tag that only logs goes on doing so
    assert_eq!(ask(&[(302, "SURE")], &[(302, ChallengeV2)]), "302:challenge_v2<block | 302, then 302:logonly");
    assert_eq!(ask(&[(302, "SOFT")], &[(302, Block)]), "302:logonly<logonly | 302, then 302:logonly");
    // a login over its limit: the node's most is not the site's
    assert_eq!(ask(&[(501, "WP")], &[(501, Block)]), "501:block<challenge_v2 | 501, then 501:block");
    // what is off in the file stays off, and what is excluded says nothing
    assert_eq!(ask(&[(701, "X")], &[(701, Block)]), " | 0, then -");
    assert_eq!(ask(&[(104, "X")], &[(104, Disabled)]), " | 0, then -");
    // all of them only log, 614 too, but the one that is named
    assert_eq!(ask(&[(104, "X"), (302, "X"), (614, "BUDGET")], &[(0, Logonly)]), "104:logonly<block 302:logonly<challenge_v2 614:logonly<challenge_v2 | 104, then 104:logonly");
    assert_eq!(ask(&[(104, "X"), (302, "X")], &[(0, Logonly), (104, Block)]), "104:block<block | 104, then 104:block");
    // where all only log, what would have done the most heads it, before what only ever logs
    assert_eq!(ask(&[(612, "X"), (302, "X"), (322, "X")], &[(0, Logonly)]), "302:logonly<challenge_v2 322:logonly<challenge_v2 612:logonly<logonly | 302, then 302:logonly");
    assert_eq!(ask(&[(302, "X"), (104, "X")], &[(302, Logonly), (104, Logonly)]), "104:logonly<block 302:logonly<challenge_v2 | 104, then 104:logonly");
    assert_eq!(ask(&[(302, "SOFT"), (322, "X")], &[(322, Logonly)]), "302:logonly 322:logonly<challenge_v2 | 322, then 322:logonly");
    // 614 does not speak for a rule that only logs here
    assert_eq!(ask(&[(614, "BUDGET")], &[(104, Logonly)]), " | 0, then -");
    // a rule that blocks elsewhere bans here too, also behind another that the site softened
    assert_eq!(ask(&[(104, "X"), (301, "X")], &[(104, Logonly), (301, Block)]), "104:logonly<block 301:block<block | 301, then 301:block");
    // 333 is 329 with a login's cookie, and 329 says nothing where it hit
    let both = [(329, "X"), (333, "X")];
    assert_eq!(ask(&both, &[]), "333:block | 333, then 333:block");
    assert_eq!(ask(&both, &[(329, Logonly)]), "333:logonly<block | 333, then 333:logonly");
    assert_eq!(ask(&both, &[(329, ChallengeV2)]), "333:challenge_v2<block | 333, then 333:logonly");
    assert_eq!(ask(&both, &[(329, Logonly), (333, ChallengeV2)]), "333:logonly<block | 333, then 333:logonly");
    assert_eq!(ask(&both, &[(329, Disabled)]), " | 0, then -");
    // 613 stands down where 604 is off, and does no more than 604 where that is set
    assert_eq!(ask(&[(604, "X"), (613, "X")], &[]), "604:challenge_v2 613:block | 613, then 613:block");
    assert_eq!(ask(&[(604, "X"), (613, "X")], &[(604, Logonly)]), "604:logonly<challenge_v2 613:logonly<block | 613, then 613:logonly");
    assert_eq!(ask(&[(604, "X"), (613, "X")], &[(604, Disabled)]), " | 0, then -");
    // no such number: nothing changes
    assert_eq!(ask(&[(104, "X")], &[(0, Block)]), "104:block | 104, then 104:block");
    assert_eq!(Site::read(&[104 | 9 << 16, 0, 1 << 20]), Site::default());
}

/// What the judge says when it could not judge, and which rules it says could not say.
#[test]
fn when_it_falls_over() {
    let rule = |id: u32, mode: &str, family: &str, more: &str| format!(r#"{{"id": {id}, "mode": "{mode}", "tags": ["{family}"]{more}}}"#);
    let file = [
        rule(104, "block", "WAF_SECRET_FILE", r#", "hold": true, "modes": {"SOFT": "logonly"}"#),
        rule(201, "challenge_v2", "WAF_BAD_UA", ""),
        rule(302, "challenge_v2", "WAF_XSS", ""),
        rule(410, "challenge", "WAF_WEBSHELL", ""),
        rule(501, "challenge_v2", "WAF_AUTH_BURST", ""),
        rule(502, "challenge_v2", "WAF_AUTH_BURST", ""),
        rule(512, "challenge_v2", "WAF_AUTH_BURST", ""),
        rule(607, "challenge_v2", "WAF_HDR", ""),
        rule(612, "logonly", "WAF_FETCH_METADATA", ""),
        rule(614, "challenge_v2", "WAF_UNREAD", ""),
    ];
    let judge = Judge::read(&json::parse(format!("[{}]", file.join(",")).as_bytes(), json::Limits::default()).unwrap());
    let hit = |id: u32, tag: &'static str| Asks::found(&One { id, tag, value: b"", number: 9, body: false, key: None, past: false });
    let head = |number: u32| Hit { number, ..hit(502, "AUTH_WP_LOGIN_HEAD") };
    // the hits on the request and on its body; the action, the time, and what is left of it after a challenge
    let most = |hits: &[Hit], body: &[Hit], skip: &[u32], critical_only: bool, node: &Node| {
        let case = Case {
            asked: &Asked::default(),
            names: Names::default(),
            request: hits,
            request_nr: &[],
            body,
            body_nr: &[],
            site: &Site::read(skip),
            critical_only,
            node,
        };
        let (v, cleared) = judge.strongest(&case, After { challenge: Mode::Logonly, high_risk: Mode::Block });
        assert!(v.hits.iter().all(|h| (h.id, &h.reason[..]) == (614, &b"WAF_UNREAD:JUDGE"[..])) && v.hits.len() < 2);
        assert_eq!(v.head.is_some(), cleared.is_some());
        v.headline().zip(cleared).map(|(h, c)| (h.action.name(), h.ttl, c.action.name(), c.converted))
    };
    let node = Node::default();
    let all = [hit(612, "X"), hit(302, "X"), hit(104, "X"), hit(410, "X"), hit(501, "X"), head(0), hit(512, "X"), hit(614, "X"), hit(999, "X")];
    let block = Some(("block", 10, "block", false));
    let soft = Some(("challenge_v2", 600, "logonly", true));
    assert_eq!(most(&all, &[], &[], false, &node), block);
    assert_eq!(most(&all, &[], &[104], false, &node), Some(("challenge_v2", 600, "block", true)), "410 is of high risk, though 302 asks for more");
    assert_eq!(most(&all, &[], &[104, 410], false, &node), soft);
    assert_eq!(most(&all, &[], &[], true, &node), Some(("challenge", 600, "block", true)), "a webshell stays on");
    assert_eq!(most(&all[..1], &[], &[], false, &node), Some(("logonly", 600, "logonly", false)));
    assert_eq!(most(&[hit(104, "SOFT")], &[], &[], false, &node), Some(("logonly", 600, "logonly", false)));
    // a login is no attack, nor what 614 says of others
    assert_eq!(most(&all[4..], &[], &[], false, &node), None);
    // but for what no browser sends, which 502 does not count
    for probe in [head(1), hit(502, "AUTH_WP_LOGIN_NO_UA_REF"), Hit { number: 0, ..hit(502, "AUTH_WP_LOGIN_NO_UA_REF") }] {
        let one = std::slice::from_ref(&probe);
        assert_eq!(most(one, &[], &[], false, &node), soft);
        assert_eq!(most(one, &[], &[502], false, &node), None);
        assert_eq!(most(one, &[], &[], true, &node), None, "where the owner switched the WAF off");
    }
    // (on a body it is never counted)
    assert_eq!(most(&[], &all[4..7], &[], false, &node), soft);
    let off = Node { modes: [(302, Mode::Disabled)].into(), ..Node::default() };
    assert_eq!(most(&all[1..2], &[], &[], false, &off), None);
    // the body's count too, but not what was found past what the rules read
    assert_eq!(most(&[], &all[1..2], &[], false, &node), soft);
    assert_eq!(most(&all[..1], &[Hit { past: true, ..hit(302, "X") }], &[], false, &node), Some(("logonly", 600, "logonly", false)));
    // what blocks whatever its mode says: a scanner by its name or its score, and 607
    let scored = |n: u32, tag: &'static str| Hit { number: n, ..hit(201, tag) };
    assert_eq!(most(&[scored(0, "UA_SQLMAP")], &[], &[], false, &node), block);
    assert_eq!(most(&[scored(99, "UA_X")], &[], &[], false, &node), block);
    assert_eq!(most(&[scored(5, "UA_EMPTY+URI_ENV")], &[], &[], false, &node), block);
    assert_eq!(most(&[scored(5, "UA_EMPTY")], &[], &[], false, &node), soft);
    assert_eq!(most(&[hit(607, "X")], &[], &[], false, &node), block);

    // the rules could not even be asked: 614's own, as the node and the vhost have it
    let nothing = |judge: &Judge, node: &Node, skip: &[u32]| {
        let (v, cleared) = judge.nothing_said(node, &Site::read(skip), After { challenge: Mode::Logonly, high_risk: Mode::Block });
        v.headline().zip(cleared).map(|(h, c)| (h.id, String::from_utf8_lossy(&h.reason).into_owned(), h.action.name(), h.ttl, c.action.name(), c.converted))
    };
    let said = |action, ttl, cleared, turned| Some((614, "WAF_UNREAD:ENGINE".to_string(), action, ttl, cleared, turned));
    assert_eq!(nothing(&judge, &node, &[]), said("challenge_v2", 600, "logonly", true));
    assert_eq!(nothing(&judge, &node, &[614]), None);
    let of = |m| Node { modes: [(614, m)].into(), ..Node::default() };
    assert_eq!(nothing(&judge, &of(Mode::Disabled), &[]), None);
    assert_eq!(nothing(&judge, &of(Mode::Block), &[]), said("block", 10, "block", false));
    let none = Judge::read(&json::parse(b"[]", json::Limits::default()).unwrap());
    assert_eq!(nothing(&none, &node, &[]), said("challenge_v2", 600, "logonly", true));

    assert_eq!(judge.silent(&[302, 104, 999], None), [104, 302]);
    assert_eq!(judge.silent(&[302, 104], Some((b"302.7", 2))), [104]);
    assert_eq!(judge.silent(&[302, 104], Some((b"302", 9))), [0; 0], "more than it names: the request's own doing");
    assert_eq!(judge.silent(&[], None), [0; 0]);
}

/// A rule that only logs, but for one of its tags, and that could not be asked: 614 speaks for it, but not on a site that set
/// it to log only.
#[test]
fn a_site_that_only_logs_a_rule_hears_nothing_of_its_tags() {
    let file = r#"[{"id": 614, "mode": "challenge_v2", "tags": ["WAF_UNREAD"]},
        {"id": 441, "mode": "logonly", "tags": ["WAF_X"], "modes": {"A": "challenge_v2"}},
        {"id": 442, "mode": "logonly", "tags": ["WAF_X"]}]"#;
    let judge = Judge::read(&json::parse(file.as_bytes(), json::Limits::default()).unwrap());
    assert_eq!(judge.problems(), &[] as &[String]);
    let asked = Asked { method: b"POST", body: Some(b"x"), ..Asked::default() };
    let (node, of) = (Node::default(), Asks::default());
    let does = |rule: u32, site: &[u32]| {
        let hits = [Asks::found(&One { id: 614, tag: "BUDGET", value: rule.to_string().leak().as_bytes(), number: 1, body: false, key: None, past: false })];
        let (site, nr) = (Site::read(site), [rule]);
        let case = Case { asked: &asked, names: Names::default(), request: &hits, request_nr: &nr, body: &[], body_nr: &[], site: &site, critical_only: false, node: &node };
        let v = judge.judge(&case, &mut Answers { of: &of, longer: false, asked: Vec::new() });
        v.headline().map_or("-", |h| h.action.name())
    };
    assert_eq!(does(441, &[]), "challenge_v2");
    assert_eq!(does(442, &[]), "-");
    assert_eq!(does(441, &[Site::entry(441, Mode::Logonly)]), "-");
    assert_eq!(does(441, &[Site::entry(441, Mode::ChallengeV2)]), "challenge_v2");
}

/// Some rules do less for some of what they find (418 only logs what it is not sure of). Where a node raised such a
/// rule, that can be the mode the file has for it again, and then a tag that the file has above it counts: what stands
/// in for the verdict has to know of it.
#[test]
fn a_tag_above_its_rule_is_known_when_it_falls_over() {
    let read = |id: u32, mode: &str, tags: &[&str], own: &str| {
        let modes: Vec<String> = tags.iter().map(|t| format!(r#""{t}": "{own}""#)).collect();
        // 333 does no more than 329
        let with = if id == 333 { r#", {"id": 329, "mode": "logonly", "tags": ["WAF_X"]}"# } else { "" };
        let file = format!(r#"[{{"id": {id}, "mode": "{mode}", "tags": ["WAF_X"], "modes": {{{}}}}}{with}]"#, modes.join(","));
        let judge = Judge::read(&json::parse(file.as_bytes(), json::Limits::default()).unwrap());
        assert_eq!(judge.problems(), &[] as &[String]);
        judge
    };
    let set = |id: u32, m: Mode| Node { modes: [(id, m)].into(), ..Node::default() };
    let hits = [Asks::found(&One { id: 418, tag: "X", value: b"", number: 0, body: false, key: None, past: false })];
    let asked = Asked { method: b"POST", body: Some(b"x"), ..Asked::default() };
    let both = |node: &Node, site: &[u32]| {
        let site = Site::read(site);
        let case = Case {
            asked: &asked,
            names: Names::default(),
            request: &hits,
            request_nr: &[],
            body: &[],
            body_nr: &[],
            site: &site,
            critical_only: false,
            node,
        };
        let judge = read(418, "logonly", &["X"], "block");
        let v = judge.judge(&case, &mut Answers { of: &Asks::default(), longer: false, asked: Vec::new() });
        never_less_when_it_falls_over(&judge, &case, &v);
        let (instead, cleared) = judge.strongest(&case, After { challenge: Mode::Logonly, high_risk: Mode::Block });
        let does = |v: &Verdict| v.headline().map_or("-", |h| h.action.name());
        (does(&v), does(&instead), cleared.map_or("-", |c| c.action.name()))
    };
    assert_eq!(both(&Node::default(), &[]), ("block", "block", "block"));
    assert_eq!(both(&set(418, Mode::ChallengeV2), &[]), ("block", "block", "block"));
    assert_eq!(both(&set(418, Mode::Logonly), &[]), ("block", "block", "block"));
    assert_eq!(both(&set(418, Mode::Disabled), &[]), ("-", "-", "-"));
    // a site's own mode is the most, for the tag too
    assert_eq!(both(&set(418, Mode::ChallengeV2), &[Site::entry(418, Mode::Logonly)]), ("logonly", "logonly", "logonly"));
    assert_eq!(both(&set(418, Mode::ChallengeV2), &[Site::entry(418, Mode::Challenge)]), ("challenge", "challenge", "logonly"));

    // and each rule, whatever the file and the node have for it and for its tag, with a mode of the site's and without
    let limited = Node { php_multipart: Mode::Logonly, ..Node::default() };
    let nodes: Vec<Node> = [Node::default(), limited, other().1].iter().flat_map(|of| MODES.map(|m| (of.clone(), Mode::of(m).unwrap()))).map(|(of, m)| Node { modes: [(0, m)].into(), ..of }).collect();
    let (mut n, mut above) = (0, BTreeSet::new());
    for h in every() {
        for page in [0, 2, 3, 18, 44].map(|i| &PAGES[i]) {
            let body = vec![b'x'; page.body];
            let headers: Vec<(&[u8], &[u8])> = page.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
            let asked = Asked {
                method: page.method.as_bytes(),
                uri: Some(page.uri().as_bytes()),
                raw_uri: Some(page.raw.as_bytes()),
                query: Some(page.query().as_bytes()),
                cookie: Some(page.cookie.as_bytes()),
                body: Some(&body),
                client: Some(page.client.as_bytes()),
                peer: Some(page.peer.as_bytes()),
                headers: &headers,
                ..Asked::default()
            };
            let hit = [Asks::found(&h)];
            let (request, of_body): (&[Hit], &[Hit]) = if h.body { (&[], &hit) } else { (&hit, &[]) };
            let judged = |judge: &Judge, site: &Site, node: &Node| {
                let case = Case {
                    asked: &asked,
                    names: names(page),
                    request,
                    request_nr: &[],
                    body: of_body,
                    body_nr: &[],
                    site,
                    critical_only: false,
                    node,
                };
                let of = Asks { over: true, name: Some("a.php"), ..Asks::default() };
                let v = judge.judge(&case, &mut Answers { of: &of, longer: false, asked: Vec::new() });
                never_less_when_it_falls_over(judge, &case, &v);
                v
            };
            // the tag as the judge reads it (416 adds the body's type), and as the rule says it
            let plain = judged(&read(h.id, "block", &[], "block"), &Site::default(), &Node::default());
            let word = plain.headline().and_then(|r| r.reason.split(|c| *c == b':').nth(1)).map_or("", |w| std::str::from_utf8(w).unwrap());
            let keys: BTreeSet<&str> = [h.tag, word].into();
            let keys: Vec<&str> = keys.into_iter().collect();
            for (mode, own) in MODES.iter().flat_map(|m| MODES[1..].iter().map(move |o| (m, o))) {
                let judge = read(h.id, mode, &keys, own);
                for node in &nodes {
                    let has = node.modes[&0];
                    let node = Node { modes: [(h.id, has)].into(), ..node.clone() };
                    judged(&judge, &Site::read(&[Site::entry(h.id, Mode::ChallengeV2)]), &node);
                    let v = judged(&judge, &Site::default(), &node);
                    n += 2;
                    // more than the node raised it to: only a rule that did less for this does that
                    if has > Mode::of(mode).unwrap() && v.hits.iter().any(|r| r.id == h.id && r.action > has) {
                        above.insert(h.id);
                    }
                }
            }
        }
    }
    println!("{n} cases");
    // `DOES_LESS`, with 201 and 607, which block whatever their mode, and 501, a login, which nothing stands in for
    assert_eq!(above, BTreeSet::from([201, 333, 416, 418, 438, 501, 510, 605, 607, 10011, 10028, 10036, 10042]));
}

/// The judge knows more of some words than what stands in for it, which asks nobody: what an uploaded file is called,
/// what a second look finds, which rules another method's body would meet. Whatever mode the file has for such a word, or
/// for the start of it, the stand-in does no less.
#[test]
fn a_mode_by_what_only_the_caller_knows() {
    let hit = |id: u32, tag: &'static str, body: bool, number: u32| One { id, tag, value: b"", number, body, key: None, past: false };
    let read = |id: u32, mode: &str, modes: &[(&str, &str)]| {
        let modes: Vec<String> = modes.iter().map(|(t, m)| format!(r#""{t}": "{m}""#)).collect();
        let file = format!(r#"[{{"id": {id}, "mode": "{mode}", "tags": ["WAF_X"], "modes": {{{}}}}}]"#, modes.join(","));
        let judge = Judge::read(&json::parse(file.as_bytes(), json::Limits::default()).unwrap());
        assert_eq!(judge.problems(), &[] as &[String]);
        judge
    };
    let does = |v: &Verdict| v.headline().map_or("-", |h| h.action.name());
    // a request of the page with this hit, or none, and a second look that finds 301: the verdict, and what stands in for it
    let both = |judge: &Judge, page: &Page, h: Option<&One>, name: Option<&'static str>, node: &Node, site: &[u32], critical_only: bool| {
        let body = vec![b'x'; page.body];
        let headers: Vec<(&[u8], &[u8])> = page.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let asked = Asked {
            method: page.method.as_bytes(),
            uri: Some(page.uri().as_bytes()),
            query: Some(page.query().as_bytes()),
            body: Some(&body),
            body_budget: page.budget(),
            client: Some(page.client.as_bytes()),
            headers: &headers,
            ..Asked::default()
        };
        let hits: Vec<Hit> = h.map(Asks::found).into_iter().collect();
        let (request, of_body): (&[Hit], &[Hit]) = if h.is_some_and(|h| h.body) { (&[], &hits) } else { (&hits, &[]) };
        let found = vec![hit(301, "SQLI", false, 0)];
        let of = Asks { name, wide: found.clone(), posted: found, ..Asks::default() };
        let case = Case {
            asked: &asked,
            names: Names::default(),
            request,
            request_nr: &[],
            body: of_body,
            body_nr: &[],
            site: &Site::read(site),
            critical_only,
            node,
        };
        let v = judge.judge(&case, &mut Answers { of: &of, longer: page.longer(), asked: Vec::new() });
        never_less_when_it_falls_over(judge, &case, &v);
        let (instead, _) = judge.strongest(&case, After { challenge: Mode::Logonly, high_risk: Mode::Block });
        (does(&v), does(&instead))
    };
    let (any, none) = (Node::default(), &[] as &[u32]);
    let php = hit(401, "UPLOAD_FNAME_PHP", true, 0);
    let deep = hit(415, "UPLOAD_PHP_TAG_DEEP", true, 0);
    let ping = hit(511, "AUTH_WP_XMLRPC_PINGBACK", false, 1);
    let delete = hit(448, "DELETE", false, 3);
    let one = |id, mode, modes: &[(&str, &str)], h, name, node: &Node| both(&read(id, mode, modes), &PLAIN, Some(h), name, node, none, false);
    // the file's name is behind what the mode is for, or is a part of it (415's has the byte behind it: `Answers::file_name`)
    assert_eq!(one(401, "challenge_v2", &[("UPLOAD_FNAME:php", "logonly")], &php, Some("a.php"), &any), ("challenge_v2", "challenge_v2"));
    assert_eq!(one(401, "challenge_v2", &[("UPLOAD_FNAME:php:a.php", "block")], &php, Some("a.php"), &any), ("block", "block"));
    assert_eq!(one(401, "challenge_v2", &[("UPLOAD_FNAME", "logonly")], &php, Some("a.php"), &any), ("logonly", "logonly"));
    assert_eq!(one(415, "challenge_v2", &[("UPLOAD_PHP_TAG_DEEP:php77", "block")], &deep, Some("a.php"), &any), ("block", "block"));
    assert_eq!(one(415, "block", &[("UPLOAD_PHP_TAG_DEEP:-", "logonly")], &deep, Some("a.php"), &any), ("block", "block"));
    assert_eq!(one(415, "block", &[("UPLOAD_PHP_TAG_DEEP", "logonly")], &deep, Some("a.php"), &any), ("logonly", "logonly"));
    // another kind's mode is not this one's
    assert_eq!(one(401, "challenge_v2", &[("UPLOAD_FNAME:phtml:a", "block")], &php, Some("a.php"), &any), ("challenge_v2", "challenge_v2"));
    // the judge has no `:REAL` in its word
    assert_eq!(one(511, "block", &[("AUTH_WP_XMLRPC_PINGBACK:REAL", "logonly")], &ping, None, &any), ("block", "block"));
    assert_eq!(one(511, "block", &[("AUTH_WP_XMLRPC_PINGBACK", "logonly")], &ping, None, &any), ("logonly", "logonly"));

    // the second look: only where there is more of the body than was read, and not where the rule is off
    let long = Page { headers: &[FORM], body: 40_000, ..PLAIN };
    let short = Page { body: 3, ..long };
    let wide = read(427, "logonly", &[("WIDE", "block")]);
    let none_or_wide = |page: &Page, site: &[u32], critical: bool| both(&wide, page, None, None, &any, site, critical).1;
    let off = Node { modes: [(427, Mode::Disabled)].into(), ..Node::default() };
    assert_eq!(both(&wide, &long, None, None, &off, none, false).1, "-");
    assert_eq!(none_or_wide(&long, none, false), "block");
    assert_eq!(none_or_wide(&long, &[Site::entry(427, Mode::Challenge)], false), "challenge");
    for (page, site, critical) in [(&short, none, false), (&long, &[427][..], false), (&long, none, true), (&Page { headers: &[], ..long }, none, false)] {
        assert_eq!(none_or_wide(page, site, critical), "-");
    }
    // (only to log it is no hit by itself, for it may have found nothing)
    assert_eq!(both(&read(427, "logonly", &[]), &long, None, None, &any, none, false).1, "-");

    // and each, with every two modes for its word, for the parts of it, and for words of others
    let (mut n, mut raised) = (0, BTreeSet::new());
    let cases: [(u32, Option<&One>, &[&str]); 7] = [
        (401, Some(&php), &["UPLOAD_FNAME_PHP", "UPLOAD_FNAME", "UPLOAD_FNAME:php", "UPLOAD_FNAME:php:a.php", "UPLOAD_FNAME:php:b"]),
        (414, Some(&hit(414, "ZIP_PHP", true, 0)), &["ZIP_PHP", "ZIP_PHP:a.php", "ZIP_PHP:b"]),
        (415, Some(&deep), &["UPLOAD_PHP_TAG_DEEP", "UPLOAD_PHP_TAG_DEEP:php77", "UPLOAD_PHP_TAG_DEEP:-", "UPLOAD_PHP_TAG_DEEP:none"]),
        (427, None, &["WIDE", "WIDE:301", "WIDE:302"]),
        (428, None, &["WIDE", "WIDE:301", "WIDE:302"]),
        (448, Some(&delete), &["DELETE", "DELETE:301", "DELETE:302"]),
        (511, Some(&ping), &["AUTH_WP_XMLRPC_PINGBACK", "AUTH_WP_XMLRPC_PINGBACK:REAL"]),
    ];
    let asset = Page { raw: "/index.php?option=com_x&task=asset.upload", ..PLAIN };
    let plain = Page { headers: &[("content-type", "text/plain")], ..long };
    let deleted = Page { method: "DELETE", ..PLAIN };
    for (id, h, keys) in cases {
        let page = match id {
            414 => &asset,
            427 => &long,
            428 => &plain,
            448 => &deleted,
            _ => &PLAIN,
        };
        for (mode, a, b) in MODES.iter().flat_map(|m| MODES[1..].iter().flat_map(move |a| MODES.iter().map(move |b| (m, a, b)))) {
            for (i, first) in keys.iter().enumerate() {
                // (a second of `disabled` is none)
                for second in keys[i + 1..].iter().filter(|_| *b != "disabled").chain((*b == "disabled").then_some(first)) {
                    let modes = if first == second { vec![(*first, *a)] } else { vec![(*first, *a), (*second, *b)] };
                    let judge = read(id, mode, &modes);
                    // (301 is what the second look finds: it has to be on)
                    for own in MODES {
                        let node = Node { modes: [(id, Mode::of(own).unwrap()), (301, Mode::Block)].into(), ..Node::default() };
                        for name in [Some("a.php"), Some("c"), None] {
                            for site in [&[][..], &[Site::entry(id, Mode::ChallengeV2)]] {
                                let (said, _) = both(&judge, page, h, name, &node, site, false);
                                n += 1;
                                // more than the file and the node have for the rule: a mode of a word's
                                if Mode::of(said).is_some_and(|m| m > Mode::of(mode).unwrap().max(Mode::of(own).unwrap())) {
                                    raised.insert(id);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    println!("{n} cases");
    assert_eq!(raised, BTreeSet::from([401, 414, 415, 427, 428, 448, 511]), "each rule has to hit, by a mode of its word");
}
