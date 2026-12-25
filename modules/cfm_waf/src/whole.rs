//! `"scope": "whole"`: needles searched in the whole body as it streams past
//! (NATIVE-WAF.md, "Engine 2" and "As built (PR 5)").
//!
//! Nothing of the body is kept: an automaton's state per stream, which needles
//! the value being read has had, and for every target of such a rule where its
//! first match ended, in the window and past it. There are three streams: the
//! raw bytes, and the parts and fields PHP registers, decoded, in two readings
//! (`cfm_body::Tap`). There is no limit on hits for a sender to use up.
//!
//! One automaton serves all the rules on the raw bytes, one those on parts. Both
//! are DFAs, so a byte costs one table look-up whatever the needles.

use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::dfa::DFA;
use aho_corasick::{Anchored, MatchKind, StartKind};

use crate::rules::{Rule, RuleSet, Target, MAX_KEY};

/// The shortest needle: a shorter one is in every large upload by chance.
pub(crate) const NEEDLE_MIN: usize = 5;
/// The bytes of needles one file may search whole bodies for. A state of the
/// automata, so of the memory below, is a byte of them.
pub(crate) const NEEDLE_BYTES: usize = 16 << 10;
/// What a needle's byte takes in its automaton at most: a state of 256
/// transitions, and the list of the needles that end there.
pub(crate) const STATE: usize = 1200;
/// How many needles of a file may end at one byte of a body, each counted once
/// for every target that looks for it. It bounds what a byte costs: 1 to 14 ns,
/// 0.2 us where that many end (2026-12-24), which takes a file with needles like
/// `aaaaa`, `aaaaaa`, ... The raw bytes and the parts have this many each.
pub(crate) const ENDS: usize = 32;
/// Targets in a file that search whole bodies: a request holds about 130 bytes
/// for each.
pub(crate) const TARGETS: usize = 1024;
/// Needles, or lists of them, one condition needs together.
pub(crate) const TOGETHER: usize = 64;

/// What a condition looks for: any needle of a `pm` is one thing found, each
/// needle of a `pm_all` is one of its own.
#[derive(Default)]
pub(crate) struct Wanted {
    /// and which bit it sets
    pub needles: Vec<(Vec<u8>, u32)>,
    /// the bits a match has
    pub all: u64,
}

/// A target of a condition: where its needles must all be found in one value.
struct Slot {
    rule: usize,
    leg: usize,
    target: usize,
    all: u64,
}

struct Index {
    dfa: DFA,
    /// by pattern: the slots that look for it, and the bit it sets
    uses: Vec<Vec<(usize, u64)>>,
}

/// Every whole-body needle of a loaded file.
pub(crate) struct Search {
    slots: Vec<Slot>,
    raw: Option<Index>,
    parts: Option<Index>,
}

/// A needle taken: for how many targets, and how many end where it does.
type Used<'r> = (&'r [u8], usize, usize);

/// What the rules of a file may still ask for. A rule that does not fit takes
/// nothing from the ones after it.
struct Room<'r> {
    targets: usize,
    bytes: usize,
    /// of the memory for the file's automata
    memory: usize,
    /// on parts and on the raw bytes
    used: [Vec<Used<'r>>; 2],
}

impl<'r> Room<'r> {
    fn take(&mut self, rule: &'r Rule) -> Result<(), String> {
        let (mut targets, mut bytes) = (0, 0);
        for (_, w, ts) in rule.whole() {
            targets += ts.len();
            // the targets on parts share one automaton
            let on = [true, false]
                .iter()
                .filter(|&&p| ts.iter().any(|t| t.parts() == p));
            bytes += on.count() * w.needles.iter().map(|(n, _)| n.len()).sum::<usize>();
        }
        if targets > self.targets {
            return Err(format!(
                "scope whole: the file's rules pass {TARGETS} targets"
            ));
        }
        if bytes > self.bytes {
            return Err(format!(
                "scope whole: the file's needles pass {NEEDLE_BYTES} bytes"
            ));
        }
        if bytes * STATE > self.memory {
            return Err("scope whole: the file's rules leave too little memory".into());
        }
        let had = [self.used[0].len(), self.used[1].len()];
        let mut raised = Vec::new();
        for (_, w, ts) in rule.whole() {
            for raw in [false, true] {
                let on = ts.iter().filter(|t| t.parts() != raw).count();
                let used = &mut self.used[usize::from(raw)];
                for (n, _) in w.needles.iter().filter(|_| on > 0) {
                    let (mut ends, mut most) = (on, 0);
                    for (i, (o, times, all)) in used.iter_mut().enumerate() {
                        if n.ends_with(o) {
                            ends += *times;
                        } else if o.ends_with(n) {
                            *all += on;
                            most = most.max(*all);
                            raised.push((raw, i, on));
                        }
                    }
                    used.push((n, on, ends));
                    if ends.max(most) > ENDS {
                        for (raw, i, on) in raised {
                            self.used[usize::from(raw)][i].2 -= on;
                        }
                        self.used[0].truncate(had[0]);
                        self.used[1].truncate(had[1]);
                        return Err(format!(
                            "scope whole: more than {ENDS} needles end at one byte"
                        ));
                    }
                }
            }
        }
        self.targets -= targets;
        self.bytes -= bytes;
        self.memory -= bytes * STATE;
        Ok(())
    }
}

/// The rules that ask for more than is left, in the file's order, and why.
/// `memory`: what the file's other automata left.
pub(crate) fn too_much(rules: &[Rule], memory: usize) -> Vec<(u32, String)> {
    let mut room = Room {
        targets: TARGETS,
        bytes: NEEDLE_BYTES,
        memory,
        used: Default::default(),
    };
    rules
        .iter()
        .filter_map(|r| Some((r.id, room.take(r).err()?)))
        .collect()
}

fn index(slots: &[(usize, &Wanted)]) -> Result<Option<Index>, String> {
    let mut all: Vec<&[u8]> = slots
        .iter()
        .flat_map(|(_, w)| w.needles.iter().map(|(n, _)| n.as_slice()))
        .collect();
    all.sort_unstable();
    all.dedup();
    if all.is_empty() {
        return Ok(None);
    }
    let mut uses = vec![Vec::new(); all.len()];
    for (slot, w) in slots {
        for (n, bit) in &w.needles {
            if let Ok(p) = all.binary_search(&n.as_slice()) {
                uses[p].push((*slot, 1u64 << bit));
            }
        }
    }
    let dfa = DFA::builder()
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(true)
        .start_kind(StartKind::Unanchored)
        .prefilter(false)
        .build(&all)
        .map_err(|e| format!("scope: {e}"))?;
    Ok(Some(Index { dfa, uses }))
}

impl Search {
    /// From the rules that loaded; None when none of them searches whole bodies.
    pub fn new(set: &RuleSet) -> Result<Option<Search>, String> {
        let mut slots = Vec::new();
        let (mut raw, mut parts) = (Vec::new(), Vec::new());
        for (r, rule) in set.rules.iter().enumerate() {
            for (l, w, targets) in rule.whole() {
                for (t, target) in targets.iter().enumerate() {
                    let on = if target.parts() { &mut parts } else { &mut raw };
                    on.push((slots.len(), w));
                    slots.push(Slot {
                        rule: r,
                        leg: l,
                        target: t,
                        all: w.all,
                    });
                }
            }
        }
        if slots.is_empty() {
            return Ok(None);
        }
        let (raw, parts) = (index(&raw)?, index(&parts)?);
        Ok(Some(Search { slots, raw, parts }))
    }

    #[cfg(test)]
    fn memory(&self) -> usize {
        let of = |i: &Option<Index>| i.as_ref().map_or(0, |i| i.dfa.memory_usage());
        of(&self.raw) + of(&self.parts)
    }
}

struct Stream {
    sid: StateID,
    /// the value being read, by number, and what of it a slot's condition has
    value: u64,
    seen: Vec<(u64, u64)>,
    file: bool,
    class: &'static str,
    key: Option<Vec<u8>>,
}

impl Stream {
    fn new(i: &Index, slots: usize) -> Option<Stream> {
        Some(Stream {
            sid: i.dfa.start_state(Anchored::No).ok()?,
            value: 1,
            seen: vec![(0, 0); slots],
            file: false,
            class: "",
            key: None,
        })
    }
}

/// Where a condition's match ended.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Found {
    /// the raw offset behind its last byte
    pub end: u64,
    pub inside: bool,
    pub key: Option<Vec<u8>>,
}

/// One request's body, searched as it streams past: for the rules whose `when`
/// matches as it begins.
pub struct Whole<'r> {
    set: &'r RuleSet,
    search: &'r Search,
    /// by rule
    on: Vec<bool>,
    raw: Option<Stream>,
    /// the first reading and PHP's own (`cfm_body::Tap`)
    parts: [Option<Stream>; 2],
    /// raw bytes read
    len: u64,
    /// by slot: the first match in the window, and past it
    found: Vec<[Option<Found>; 2]>,
}

impl<'r> Whole<'r> {
    /// None when no rule that searches whole bodies is for this request.
    pub fn new(set: &'r RuleSet, method: &[u8], headers: &[(&[u8], &[u8])]) -> Option<Whole<'r>> {
        let search = set.search.as_ref()?;
        let on = set.applies(method, headers);
        let on: Vec<bool> = on.iter().map(|&legs| legs != 0).collect();
        // a rule that is not for this request costs it nothing
        let live = |raw: bool| {
            search
                .slots
                .iter()
                .any(|s| on[s.rule] && set.rules[s.rule].target(s.leg, s.target).parts() != raw)
        };
        let n = search.slots.len();
        let stream = |i: &Option<Index>, raw| {
            let i = i.as_ref().filter(|_| live(raw))?;
            Stream::new(i, n)
        };
        let raw = stream(&search.raw, true);
        let parts = [stream(&search.parts, false), stream(&search.parts, false)];
        if raw.is_none() && parts[0].is_none() {
            return None;
        }
        Some(Whole {
            set,
            search,
            on,
            raw,
            parts,
            len: 0,
            found: vec![[None, None]; n],
        })
    }

    /// It wants the parts and fields too.
    pub fn parts(&self) -> bool {
        self.parts[0].is_some()
    }

    /// The body's next raw bytes.
    pub fn raw(&mut self, bytes: &[u8]) {
        let at = self.len;
        self.len += bytes.len() as u64;
        if let (Some(i), Some(s)) = (&self.search.raw, &mut self.raw) {
            feed(
                self.set,
                self.search,
                i,
                &self.on,
                &mut self.found,
                s,
                None,
                at,
                bytes,
            );
        }
    }

    /// A part or a field PHP registers begins (`cfm_body::Tap::Part`).
    pub fn part(&mut self, inside: bool, file: bool, name: &[u8], class: &'static str) {
        let (Some(i), Some(s)) = (&self.search.parts, &mut self.parts[usize::from(inside)]) else {
            return;
        };
        if let Ok(sid) = i.dfa.start_state(Anchored::No) {
            s.sid = sid;
        }
        s.value += 1;
        s.file = file;
        s.class = class;
        let key = s.key.get_or_insert_default();
        key.clear();
        key.extend_from_slice(&name[..name.len().min(MAX_KEY)]);
    }

    /// The next bytes of its value, the first at raw offset `at`
    /// (`cfm_body::Tap::Bytes`).
    pub fn bytes(&mut self, inside: bool, at: u64, bytes: &[u8]) {
        if let (Some(i), Some(s)) = (&self.search.parts, &mut self.parts[usize::from(inside)]) {
            feed(
                self.set,
                self.search,
                i,
                &self.on,
                &mut self.found,
                s,
                Some(inside),
                at,
                bytes,
            );
        }
    }

    /// The whole body went by, and the rule was looked for in it.
    pub(crate) fn read(&self, rule: usize, len: u64) -> bool {
        self.len == len && self.on.get(rule) == Some(&true)
    }

    /// Where a target's needles were found, in the window or past it.
    pub(crate) fn found(
        &self,
        rule: usize,
        leg: usize,
        target: usize,
        past: bool,
    ) -> Option<&Found> {
        let s = self
            .search
            .slots
            .binary_search_by_key(&(rule, leg, target), |s| (s.rule, s.leg, s.target))
            .ok()?;
        self.found[s][usize::from(past)].as_ref()
    }
}

/// `inside`: None for the raw bytes.
#[allow(clippy::too_many_arguments)]
fn feed(
    set: &RuleSet,
    search: &Search,
    i: &Index,
    on: &[bool],
    found: &mut [[Option<Found>; 2]],
    s: &mut Stream,
    inside: Option<bool>,
    at: u64,
    bytes: &[u8],
) {
    let mut sid = s.sid;
    for (k, &b) in bytes.iter().enumerate() {
        sid = i.dfa.next_state(Anchored::No, sid, b);
        if !i.dfa.is_match(sid) {
            continue;
        }
        let end = at + k as u64 + 1;
        let past = end > set.window;
        for m in 0..i.dfa.match_len(sid) {
            for &(slot, bit) in &i.uses[i.dfa.match_pattern(sid, m).as_usize()] {
                let sl = &search.slots[slot];
                let wanted = on[sl.rule]
                    && match set.rules[sl.rule].target(sl.leg, sl.target) {
                        Target::File(f) => s.file && f.of_class(s.class),
                        Target::Field => !s.file,
                        _ => true,
                    };
                if !wanted {
                    continue;
                }
                let seen = &mut s.seen[slot];
                if seen.0 != s.value {
                    *seen = (s.value, 0);
                }
                seen.1 |= bit;
                if seen.1 != sl.all {
                    continue;
                }
                // the first in the body, in whatever order the readings are heard
                let f = &mut found[slot][usize::from(past)];
                let inside = inside == Some(true);
                if f.as_ref().is_none_or(|f| (end, inside) < (f.end, f.inside)) {
                    *f = Some(Found {
                        end,
                        inside,
                        key: s.key.clone(),
                    });
                }
            }
        }
    }
    s.sid = sid;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The memory a needle's byte is counted as covers what the automaton takes.
    #[test]
    fn a_state_is_counted_for_what_it_takes() {
        // every byte value, so no two share a class; and needles inside needles
        let mut all: Vec<Vec<u8>> = (0..=127u8)
            .map(|a| {
                (0..24)
                    .map(|i| match a.wrapping_mul(31).wrapping_add(i * 7) & 127 {
                        c if c < 32 || c == 127 || c == b'"' || c == b'\\' => b'_',
                        c => c.to_ascii_lowercase(),
                    })
                    .collect()
            })
            .collect();
        for n in 0..ENDS - 1 {
            all.push(vec![b'a'; NEEDLE_MIN + n]);
        }
        let v: Vec<String> = all
            .iter()
            .map(|n| format!("\"{}\"", String::from_utf8_lossy(n)))
            .collect();
        let set = RuleSet::load(
            format!(
                r#"{{"version": 1, "rules": [{{"id": 1, "tag": "A", "scope": "whole", "tf": ["lowercase"],
                "where": [{{"t": "raw"}}, {{"t": "file"}}], "match": [{{"op": "pm", "v": [{}]}}]}}]}}"#,
                v.join(",")
            )
            .as_bytes(),
        );
        assert!(set.not_loaded.is_empty(), "{:?}", set.not_loaded);
        let bytes: usize = all.iter().map(Vec::len).sum();
        let took = set.search.as_ref().map_or(0, Search::memory);
        assert!(took > 0 && took <= 2 * bytes * STATE, "{took} for {bytes}");
    }
}
