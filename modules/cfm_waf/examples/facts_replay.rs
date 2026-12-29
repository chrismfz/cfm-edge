//! Rules 418, 419 and 420 on what a node has seen: they read cfm_body's facts, so a change to one is
//! measured on the lines of its `body_facts.log` (read-only) instead of waiting for live hits.
//!
//!   ssh <node> 'zcat -f /var/log/cfm-edge/body_facts.log*' | \
//!     cargo run --locked --release --example facts_replay -- <cfm>/configs/cfm-waf.rules \
//!       [--since 2026-12-17T02:45] [--skip-ip <address>]...
//!
//! A line is `<time> <ip> <host> <METHOD> <uri> <facts>`. Prints for each hit, with tabs: the rule, its
//! tag, the method, the path, the time, the facts; and a summary to stderr. What it cannot read it
//! counts. It differs from the edge: a body that the edge did not read for the WAF counts too, as does
//! one that another rule stops first; `/cpsess` paths are left out on every host; and which hits CFM
//! blocks is its own to say (of 418's only `PAST_…_FILE` without `_SG_`; none on an installer's page).
use cfm_waf::{Asked, RuleSet};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut rules, mut since, mut skip) = (None, String::new(), Vec::new());
    while let Some(a) = args.next() {
        match a.as_str() {
            "--since" => since = args.next().expect("--since <time>"),
            "--skip-ip" => skip.push(args.next().expect("--skip-ip <address>")),
            _ => rules = Some(a),
        }
    }
    let rules = rules.expect("usage: facts_replay <cfm-waf.rules> [--since <time>] [--skip-ip <address>]...");
    let set = RuleSet::load(&std::fs::read(&rules).expect("the rules file"));
    assert!(set.error.is_none(), "{}", set.summary());
    for id in [418, 419, 420] {
        assert!(set.is_loaded(id), "rule {id} is not loaded from {rules}");
    }
    let (mut lines, mut asked, mut malformed, mut cut, mut hidden) = (0, 0, 0, 0, 0);
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for l in std::io::stdin().lock().split(b'\n') {
        let l = l.expect("stdin");
        lines += 1;
        let f: Vec<&[u8]> = l.splitn(6, |&b| b == b' ').collect();
        let &[time, ip, _, method, uri, facts] = &f[..] else {
            malformed += usize::from(!l.is_empty());
            continue;
        };
        if time < since.as_bytes() || skip.iter().any(|s| s.as_bytes() == ip) || uri.starts_with(b"/cpsess") {
            continue;
        }
        let has = |w: &[u8]| facts.windows(w.len()).any(|x| x == w);
        cut += usize::from(has(b" cut=1"));
        hidden += usize::from(has(b" hidden=") && !has(b" hidden=0"));
        let mut parts = uri.splitn(2, |&b| b == b'?');
        let (path, query) = (parts.next().unwrap(), parts.next().unwrap_or(b""));
        asked += 1;
        let a = set.ask(&Asked {
            method,
            uri: Some(path),
            raw_uri: Some(uri),
            query: Some(query),
            host: Some(b"facts.example"),
            body: Some(b"x"),
            body_budget: 2048,
            facts: Some(facts),
            ..Asked::default()
        });
        for h in a.hits.iter().filter(|h| (418..=420).contains(&h.id)) {
            *by.entry(format!("{} {}", h.id, h.tag)).or_default() += 1;
            let s = String::from_utf8_lossy;
            writeln!(out, "{}\t{}\t{}\t{}\t{}\t{}", h.id, h.tag, s(method), s(path), s(time), s(facts)).expect("stdout");
        }
    }
    eprintln!("# lines={lines} asked={asked} hits={} malformed={malformed} cut={cut} hidden={hidden}", by.values().sum::<usize>());
    for (k, n) in by {
        eprintln!("#  {n:6}  {k}");
    }
}
