#![no_main]
// What is done with the hits (src/judge.rs): any hits, page, modes and excludes. A mistake
// here costs the whole WAF for a request, so whatever comes in:
// - the headline is the strongest that was recorded (but for 614's exception), and a block
//   is never behind anything;
// - nothing of an excluded rule is recorded, nor what a site's owner switched off;
// - nobody is counted twice;
// - a rule does no more than its site says, a hit says so, and where all of a site only log, every hit is there still;
// - who has solved a challenge gets none, and what was refused stays refused;
// - what stands in for a verdict is one hit of 614's, and none where every rule is excluded;
// - a rule that could not say is said to be one only if it could not;
// - a line of hits on the body, whatever is in it, gives each rule at most once a side, and none that could
//   not say has a hit.
// The first five pieces, `\xff` between them, are the page; then 5 bytes a hit.
use cfm_waf::json::{self, Limits};
use cfm_waf::judge::{After, Case, Host, Judge, Line, Mode, Names, Node, Site};
use cfm_waf::{Asked, Hit};
use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;
use std::sync::OnceLock;

const IDS: &[u32] = &[
    101, 102, 104, 201, 202, 301, 304, 307, 308, 312, 313, 321, 322, 328, 329, 330, 333, 337, 401, 402, 403, 404, 405, 410, 412, 413, 414, 415,
    416, 417, 418, 419, 420, 426, 427, 428, 431, 434, 436, 437, 438, 439, 441, 444, 446, 447, 448, 501, 502, 510, 511, 512, 530, 531, 604, 605, 607,
    609, 613, 614, 701, 10011, 10018, 10020, 10028, 10032, 10033, 10034, 10036, 10039, 10041, 10042, 10045,
];
const TAGS: &[&str] = &[
    "X", "", "SHELL", "SQL", "XSS", "BODY", "BUDGET", "PATH", "TOOL", "TOKEN", "OVERSIZE", "OVERSIZE_WP_LOGGED_IN", "PATH_CONFUSION", "CRLF_PATH", "OBFUSCATED_ffff",
    "UPLOAD_FNAME_PHP", "UPLOAD_PHP_TAG_CHANCE", "PAST_PHP_FILE", "PAST_PHP_SG_X_FILE", "AUTH_WP_LOGIN_HEAD", "AUTH_WP_XMLRPC_MULTICALL", "GARBLED_STOP_TRUNC",
    "SSRF_FTP", "JNDI:HDR:x", "UA_EMPTY+URI_ENV", "PROXY_HDR_SQLI_", "PROXY_HDR_SQLI_X", "CT_CHARSET_BYPASS", "PAGINATION_HOOK", "FILE_INFO_ELSEWHERE",
    "DELETE",
];
const MODES: [Mode; 6] = [Mode::Disabled, Mode::Logonly, Mode::Challenge, Mode::ChallengeV2, Mode::ChallengeClick, Mode::Block];

/// By a tag, and by words that only the caller makes whole: a file's name, what a second look finds, another method's rules.
const MODES_BY_WORD: &str = r#""SHELL": "logonly", "X": "block", "UPLOAD_FNAME:php": "logonly", "UPLOAD_FNAME:php:a.php": "block",
    "UPLOAD_PHP_TAG_DEEP:-": "logonly", "WIDE": "block", "DELETE": "logonly", "DELETE:301": "block", "XSS:REAL": "logonly""#;

struct Caller {
    bits: u8,
    counted: HashSet<u32>,
    wide: Vec<Hit>,
    /// is there a body to look at once more?
    longer: bool,
}

impl Host for Caller {
    fn over(&mut self, id: u32, _: &str) -> bool {
        assert!(self.counted.insert(id), "{id} counted twice");
        self.bits & 1 == 1
    }
    fn wider(&mut self) -> Vec<Hit> {
        if self.longer { std::mem::take(&mut self.wide) } else { Vec::new() }
    }
    fn as_post(&mut self) -> (Vec<Hit>, Vec<Hit>) {
        self.wide.iter().cloned().partition(|h| h.offset % 2 == 0)
    }
    fn file_name(&mut self, _: u32, at: usize) -> Option<Vec<u8>> {
        [None, Some(b"a.php".to_vec()), Some(vec![0xc3, b'.', 0x80, b'\n']), Some(vec![b'.'; at % 90])][usize::from(self.bits >> 1 & 3)].clone()
    }
    fn wordpress_media(&mut self) -> bool {
        self.bits & 8 == 8
    }
}

fn judge() -> &'static Judge {
    static JUDGE: OnceLock<Judge> = OnceLock::new();
    JUDGE.get_or_init(|| {
        // as CFM's file has them: every third held, a place for most, a mode for some tags
        let rule = |(i, id): (usize, &u32)| {
            let mode = ["block", "challenge_v2", "logonly", "block"][i % 4];
            let family = ["WAF_CVE", "WAF_RCE", "WAF_X"][i % 3];
            let place = if i % 7 == 0 { String::new() } else { format!(r#", "cfm": {{"pos": {}, "say": {{"X": "{family}", "*": "{family}:{{tag}}!"}}}}"#, 1 + (i * 137) % 9998) };
            format!(r#"{{"id": {id}, "mode": "{mode}", "modes": {{{MODES_BY_WORD}}}, "hold": {}, "tags": ["{family}"]{place}}}"#, i % 3 == 0)
        };
        let all: Vec<String> = IDS.iter().enumerate().map(rule).collect();
        let v = json::parse(format!("[{}]", all.join(",")).as_bytes(), Limits::default()).unwrap();
        let judge = Judge::read(&v);
        assert!(judge.problems().is_empty(), "{:?}", judge.problems());
        judge
    })
}

fn line(data: &[u8]) {
    for whole in [data.to_vec(), [b"v=1 set=0123456789ab done=1 ", data].concat()] {
        let Some(l) = Line::read(&whole, "0123456789ab") else { continue };
        let mut had = HashSet::new();
        assert!(l.hits.iter().all(|h| had.insert((h.id, h.past)) && !h.tag.is_empty()));
        assert!(l.nr.iter().all(|id| !had.contains(&(*id, false))));
    }
}

fuzz_target!(|data: &[u8]| {
    line(data);
    let mut of = data.splitn(6, |&b| b == 0xff);
    let mut next = || of.next().unwrap_or(b"");
    let (uri, query, cookie, header, more, rest) = (next(), next(), next(), next(), next(), next());
    let [flags, bits, skipped, moded, hits @ ..] = rest else { return };
    let (mut request, mut body, mut wide, mut had) = (Vec::new(), Vec::new(), Vec::new(), HashSet::new());
    for h in hits.chunks_exact(5).take(40) {
        let id = IDS[usize::from(h[0]) % IDS.len()];
        let side = h[2] % 4;
        if !had.insert((id, side)) {
            continue;
        }
        let hit = Hit {
            id,
            tag: TAGS[usize::from(h[1]) % TAGS.len()].into(),
            target: "raw",
            key: (h[2] & 4 == 4).then(|| more.to_vec()),
            offset: usize::from(h[3]),
            past: side == 1,
            value: header[..header.len().min(usize::from(h[4]))].to_vec(),
            number: u32::from(h[3]),
        };
        match side {
            0 | 1 => body.push(hit),
            2 => request.push(hit),
            _ => wide.push(hit),
        }
    }
    let name = [&b"content-type"[..], b"referer", b"origin", b"x-a-token", b"host"][usize::from(*bits) % 5];
    let asked = Asked {
        method: [&b"POST"[..], b"PUT", b"GET"][usize::from(*flags) % 3],
        uri: Some(uri),
        raw_uri: Some(uri),
        query: Some(query),
        cookie: Some(cookie),
        body: Some(more),
        body_unread: flags & 8 == 8,
        client: Some(if flags & 16 == 16 { b"192.0.80.1" } else { b"203.0.113.1" }),
        peer: Some(b"203.0.113.1"),
        headers: &[(name, header), (b"content-type", more)],
        ..Asked::default()
    };
    let id = |b: u8| IDS[usize::from(b) % IDS.len()];
    let skip: HashSet<u32> = (0..*skipped % 5).map(|i| id(skipped.wrapping_mul(i + 1))).collect();
    let node = Node {
        modes: (0..*moded % 7).map(|i| (id(moded.wrapping_mul(3 + i)), MODES[usize::from(moded.wrapping_add(i)) % 6])).collect(),
        ..Node::default()
    };
    let critical_only = flags & 32 == 32;
    // some of the hits' rules with a mode of the site's, and now and then all of them
    let set: Vec<(u32, Mode)> = request.iter().chain(&body).filter(|h| h.offset % 3 == 1 && !skip.contains(&h.id)).map(|h| (h.id, MODES[1 + h.offset % 5])).collect();
    let set: std::collections::HashMap<u32, Mode> = set.into_iter().collect();
    let mut list: Vec<u32> = skip.iter().copied().chain(set.iter().map(|(id, m)| Site::entry(*id, *m))).collect();
    let all_log = moded % 8 == 7;
    if all_log {
        list.push(Site::entry(0, Mode::Logonly));
    }
    let site = Site::read(&list);
    let case = Case {
        asked: &asked,
        names: Names { panel: flags & 64 == 64, webdisk: flags & 128 == 128 },
        request: &request,
        request_nr: &[301, 402],
        body: &body,
        body_nr: &[404],
        site: &site,
        critical_only,
        node: &node,
    };
    let caller = || Caller { bits: *bits, counted: HashSet::new(), wide: wide.clone(), longer: !more.is_empty() };
    let v = judge().judge(&case, &mut caller());
    for h in &v.hits {
        // (333 is 329 with a login's cookie, and 613 goes with 604)
        let first = [(333, 329), (613, 604)].iter().find(|(i, _)| *i == h.id && !skip.contains(i)).map(|(_, f)| *f);
        let twin = first.and_then(|f| set.get(&f)).copied();
        let most = set.get(&h.id).copied().or(twin).or(all_log.then_some(Mode::Logonly));
        assert!(h.was.is_some() == most.is_some() && h.action <= most.unwrap_or(Mode::Block), "{h:?} {most:?}");
    }
    let plain: Vec<u32> = skip.iter().copied().collect();
    let was = judge().judge(&Case { site: &Site::read(&plain), ..case }, &mut caller());
    let quiet = judge().judge(&Case { site: &Site::read(&[&plain[..], &[Site::entry(0, Mode::Logonly)]].concat()), ..case }, &mut caller());
    assert!(quiet.hits.iter().all(|h| h.action == Mode::Logonly));
    // (444 is not asked where one of the rules it goes behind has spoken, and one that waits as a held block has not yet)
    assert!(was.hits.iter().all(|h| h.was.is_none() && (h.id == 444 || quiet.hits.iter().any(|q| q.id == h.id && q.reason == h.reason && q.was == Some(h.action)))), "{was:?} {quiet:?}");
    let after = After { challenge: MODES[usize::from(*moded) % 6], high_risk: MODES[usize::from(*bits) % 6] };
    let (instead, stands) = judge().strongest(&case, after);
    assert!(instead.hits.len() < 2 && instead.hits.iter().all(|h| h.id == 614 && h.action != Mode::Disabled));
    assert_eq!(stands.is_some(), instead.head.is_some());
    // never less than what it stands for, but for what counts and what 614 says
    let least = instead.headline().map_or(Mode::Logonly, |h| h.action.max(Mode::Logonly));
    let only_counted = |h: &&Hit| [501, 512].contains(&h.id) || (h.id, &h.tag[..], h.number) == (502, "AUTH_WP_LOGIN_HEAD", 0);
    let in_body = |id: u32| body.iter().any(|h| h.id == id && !h.past);
    let counted: Vec<u32> = request.iter().filter(only_counted).map(|h| h.id).filter(|id| !in_body(*id)).collect();
    assert!(v.hits.iter().all(|h| h.action <= least || h.id == 614 || counted.contains(&h.id)), "{v:?} {instead:?}");
    let silent = judge().silent(case.request_nr, Some((header, uri.len() % 4)));
    assert!(silent.iter().all(|id| case.request_nr.contains(id)));
    let cleared = judge().cleared(&v, after);
    assert_eq!(cleared.is_some(), v.head.is_some());
    if let (Some(c), Some(h)) = (cleared, v.headline()) {
        assert!(!matches!(c.action, Mode::Challenge | Mode::ChallengeV2 | Mode::ChallengeClick) && c.head < v.hits.len());
        assert!(c.converted || c.action == h.action);
        assert!(h.action != Mode::Block || !c.converted);
    }
    let Some(head) = v.headline() else {
        assert!(v.hits.is_empty());
        return;
    };
    let top = v.hits.iter().map(|h| h.action).max().unwrap();
    assert!(head.action == top || (top < Mode::Block && v.hits.iter().any(|h| h.id == 614 && h.action == top)));
    for h in &v.hits {
        assert!(h.action != Mode::Disabled && !skip.contains(&h.id));
        assert!(!critical_only || h.reason.starts_with(b"WAF_CVE"), "{h:?}");
    }
});
