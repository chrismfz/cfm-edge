#![no_main]
// The rules on a request and the first of its body (as CFM ships them) against any
// request. The input is split on 0xff: method, path as sent, query, host, cookie, then
// header name/value pairs; behind an 0xfe the body, its first byte how much of it is
// text; the host is the client too, the cookie its peer, the query what cfm_body says.
// No rule may panic (a
// fuzz build aborts on one), every rule must answer within the budget (the longest
// request there is: tests/heads.rs, the_budget), and a hit's value stays short.
use cfm_waf::fields::Posted;
use cfm_waf::files;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn set() -> &'static cfm_waf::RuleSet {
    static S: OnceLock<cfm_waf::RuleSet> = OnceLock::new();
    S.get_or_init(|| {
        let rules = [
            include_str!("../../tests/fixtures/rule-104.json"),
            include_str!("../../tests/fixtures/rule-336.json"),
            include_str!("../../tests/fixtures/rule-410.json"),
            include_str!("../../tests/fixtures/rule-413.json"),
            include_str!("../../tests/fixtures/rule-602.json"),
            include_str!("../../tests/fixtures/rule-612.json"),
            include_str!("../../tests/fixtures/rule-102.json"),
            include_str!("../../tests/fixtures/rule-105.json"),
            include_str!("../../tests/fixtures/rule-448.json"),
            include_str!("../../tests/fixtures/rule-10046.json"),
            include_str!("../../tests/fixtures/rule-10047.json"),
            include_str!("../../tests/fixtures/rule-10048.json"),
            include_str!("../../tests/fixtures/rule-10049.json"),
            include_str!("../../tests/fixtures/rule-10050.json"),
            include_str!("../../tests/fixtures/rule-452.json"),
            include_str!("../../tests/fixtures/rule-453.json"),
            include_str!("../../tests/fixtures/rule-454.json"),
            include_str!("../../tests/fixtures/rule-340.json"),
            include_str!("../../tests/fixtures/rule-341.json"),
            include_str!("../../tests/fixtures/rule-103.json"),
            include_str!("../../tests/fixtures/rule-201.json"),
            include_str!("../../tests/fixtures/rule-202.json"),
            include_str!("../../tests/fixtures/rule-308.json"),
            include_str!("../../tests/fixtures/rule-321.json"),
            include_str!("../../tests/fixtures/rule-411.json"),
            include_str!("../../tests/fixtures/rule-603.json"),
            include_str!("../../tests/fixtures/rule-604.json"),
            include_str!("../../tests/fixtures/rule-607.json"),
            include_str!("../../tests/fixtures/rule-608.json"),
            include_str!("../../tests/fixtures/rule-609.json"),
            include_str!("../../tests/fixtures/rule-613.json"),
            include_str!("../../tests/fixtures/rule-10012.json"),
            include_str!("../../tests/fixtures/rule-10023.json"),
            include_str!("../../tests/fixtures/rule-10032.json"),
            include_str!("../../tests/fixtures/rule-101.json"),
            include_str!("../../tests/fixtures/rule-302.json"),
            include_str!("../../tests/fixtures/rule-306.json"),
            include_str!("../../tests/fixtures/rule-310.json"),
            include_str!("../../tests/fixtures/rule-312.json"),
            include_str!("../../tests/fixtures/rule-313.json"),
            include_str!("../../tests/fixtures/rule-314.json"),
            include_str!("../../tests/fixtures/rule-315.json"),
            include_str!("../../tests/fixtures/rule-316.json"),
            include_str!("../../tests/fixtures/rule-317.json"),
            include_str!("../../tests/fixtures/rule-320.json"),
            include_str!("../../tests/fixtures/rule-332.json"),
            include_str!("../../tests/fixtures/rule-335.json"),
            include_str!("../../tests/fixtures/rule-801.json"),
            include_str!("../../tests/fixtures/rule-301.json"),
            include_str!("../../tests/fixtures/rule-303.json"),
            include_str!("../../tests/fixtures/rule-304.json"),
            include_str!("../../tests/fixtures/rule-305.json"),
            include_str!("../../tests/fixtures/rule-307.json"),
            include_str!("../../tests/fixtures/rule-309.json"),
            include_str!("../../tests/fixtures/rule-318.json"),
            include_str!("../../tests/fixtures/rule-319.json"),
            include_str!("../../tests/fixtures/rule-322.json"),
            include_str!("../../tests/fixtures/rule-323.json"),
            include_str!("../../tests/fixtures/rule-324.json"),
            include_str!("../../tests/fixtures/rule-325.json"),
            include_str!("../../tests/fixtures/rule-326.json"),
            include_str!("../../tests/fixtures/rule-327.json"),
            include_str!("../../tests/fixtures/rule-328.json"),
            include_str!("../../tests/fixtures/rule-330.json"),
            include_str!("../../tests/fixtures/rule-331.json"),
            include_str!("../../tests/fixtures/rule-334.json"),
            include_str!("../../tests/fixtures/rule-601.json"),
            include_str!("../../tests/fixtures/rule-605.json"),
            include_str!("../../tests/fixtures/rule-606.json"),
            include_str!("../../tests/fixtures/rule-701.json"),
            include_str!("../../tests/fixtures/rule-702.json"),
            include_str!("../../tests/fixtures/rule-329.json"),
            include_str!("../../tests/fixtures/rule-333.json"),
            include_str!("../../tests/fixtures/rule-440.json"),
            include_str!("../../tests/fixtures/rule-530.json"),
            include_str!("../../tests/fixtures/rule-10004.json"),
            include_str!("../../tests/fixtures/rule-10005.json"),
            include_str!("../../tests/fixtures/rule-10006.json"),
            include_str!("../../tests/fixtures/rule-10007.json"),
            include_str!("../../tests/fixtures/rule-10008.json"),
            include_str!("../../tests/fixtures/rule-10009.json"),
            include_str!("../../tests/fixtures/rule-10010.json"),
            include_str!("../../tests/fixtures/rule-10011.json"),
            include_str!("../../tests/fixtures/rule-10013.json"),
            include_str!("../../tests/fixtures/rule-10017.json"),
            include_str!("../../tests/fixtures/rule-10018.json"),
            include_str!("../../tests/fixtures/rule-10019.json"),
            include_str!("../../tests/fixtures/rule-10020.json"),
            include_str!("../../tests/fixtures/rule-10025.json"),
            include_str!("../../tests/fixtures/rule-10026.json"),
            include_str!("../../tests/fixtures/rule-10029.json"),
            include_str!("../../tests/fixtures/rule-10030.json"),
            include_str!("../../tests/fixtures/rule-10034.json"),
            include_str!("../../tests/fixtures/rule-10036.json"),
            include_str!("../../tests/fixtures/rule-10037.json"),
            include_str!("../../tests/fixtures/rule-10042.json"),
            include_str!("../../tests/fixtures/rule-10043.json"),
            include_str!("../../tests/fixtures/rule-10001.json"),
            include_str!("../../tests/fixtures/rule-10002.json"),
            include_str!("../../tests/fixtures/rule-10003.json"),
            include_str!("../../tests/fixtures/rule-10014.json"),
            include_str!("../../tests/fixtures/rule-10016.json"),
            include_str!("../../tests/fixtures/rule-10021.json"),
            include_str!("../../tests/fixtures/rule-10022.json"),
            include_str!("../../tests/fixtures/rule-10024.json"),
            include_str!("../../tests/fixtures/rule-10027.json"),
            include_str!("../../tests/fixtures/rule-10028.json"),
            include_str!("../../tests/fixtures/rule-10031.json"),
            include_str!("../../tests/fixtures/rule-10033.json"),
            include_str!("../../tests/fixtures/rule-10038.json"),
            include_str!("../../tests/fixtures/rule-10039.json"),
            include_str!("../../tests/fixtures/rule-10040.json"),
            include_str!("../../tests/fixtures/rule-10041.json"),
            include_str!("../../tests/fixtures/rule-10044.json"),
            include_str!("../../tests/fixtures/rule-10045.json"),
            include_str!("../../tests/fixtures/rule-338.json"),
            include_str!("../../tests/fixtures/rule-339.json"),
            include_str!("../../tests/fixtures/rule-337.json"),
            include_str!("../../tests/fixtures/rule-418.json"),
            include_str!("../../tests/fixtures/rule-419.json"),
            include_str!("../../tests/fixtures/rule-420.json"),
            include_str!("../../tests/fixtures/rule-501.json"),
            include_str!("../../tests/fixtures/rule-502.json"),
            include_str!("../../tests/fixtures/rule-510.json"),
            include_str!("../../tests/fixtures/rule-511.json"),
            include_str!("../../tests/fixtures/rule-512.json"),
            include_str!("../../tests/fixtures/rule-531.json"),
            include_str!("../../tests/fixtures/rule-614.json"),
        ];
        let s = cfm_waf::RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes());
        assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
        s
    })
}

fuzz_target!(|data: &[u8]| {
    let (head, body) = match data.iter().position(|&b| b == 0xfe) {
        Some(n) => (&data[..n], &data[n + 1..]),
        None => (data, &b""[..]),
    };
    let flags = body.first().copied().unwrap_or(0);
    let body_budget = [2048, 8192, 16384, 32768][usize::from(flags & 3)];
    let body = body.get(1..);
    let mut it = head.split(|&b| b == 0xff);
    let method = it.next().unwrap_or(b"");
    let (uri, query, host, cookie) = (it.next(), it.next(), it.next(), it.next());
    let rest: Vec<&[u8]> = it.collect();
    let headers: Vec<(&[u8], &[u8])> = rest.chunks(2).map(|c| (c[0], *c.get(1).unwrap_or(&&b""[..]))).collect();
    let q = cfm_waf::Asked {
        method,
        uri,
        raw_uri: uri,
        query,
        host,
        cookie,
        body,
        body_budget,
        body_deferred: flags & 4 != 0,
        body_unread: flags & 8 != 0,
        body_unmeasured: flags & 12 == 12,
        body_read: usize::from(flags >> 4) << 11,
        // the same bytes in another place
        client: host,
        peer: cookie,
        proxy: flags & 64 != 0,
        facts: query,
        headers: &headers,
        ..cfm_waf::Asked::default()
    };
    let ask = |q: &cfm_waf::Asked| {
        let a = set().ask(q);
        assert!(a.faults.is_empty() && (a.unread.iter().all(|id| [105, 340, 341, 452, 453, 10046, 10047, 10048, 10049, 10050].contains(id)) || data.len() > 512 << 10));
        // the rules that were not asked could have said nothing
        let each = set().ask_each(q, cfm_waf::request::BUDGET);
        assert!(!each.unread.is_empty() || !a.unread.is_empty() || format!("{:?}", a.hits) == format!("{:?}", each.hits));
        a
    };
    let a = ask(&q);
    // rule 448's look: the same body, as if a POST had sent it
    if let Some(p) = q.apart().as_post() {
        assert!(p.body == q.body && a.hits.iter().any(|h| h.id == 448));
        ask(&p);
    }
    for h in &a.hits {
        assert!(h.value.len() <= 128 && !h.tag.is_empty());
    }
    // what is asked of its files when one is hit (src/files.rs)
    let at = data.iter().map(|&b| usize::from(b)).sum::<usize>() % (body.map_or(0, <[u8]>::len) + 2);
    let names = [files::refused(&q), files::zipped(&q), files::at(&q, at).map(Into::into)];
    assert!(names.iter().flatten().all(|n| n.len() <= data.len()));
    // no file of WordPress's upload has a name that rule 401 refuses, or none
    if files::wordpress_media(&q) {
        let files = Posted::of(&q);
        let Posted::Multipart(p) = &files else { panic!() };
        assert!(p.parts.iter().filter_map(|p| p.filename.as_ref()).all(|n| n.contains(&b'.') && !n.to_ascii_lowercase().ends_with(b".php")));
    }
});
