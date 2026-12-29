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
//!
//! A condition whose `tf` begins with `base64`, or has it twice, looks in what the values
//! hold in base64, and in base64 again (engine 17, [`crate::unwrap`]): the decoders hand on
//! what they make as it comes, to an automaton of its own a layer. A match ends where the
//! character stands that gave its last byte.

use std::cell::RefCell;

use aho_corasick::automaton::{Automaton, StateID};
use aho_corasick::dfa::DFA;
use aho_corasick::{Anchored, MatchKind, StartKind};

use crate::rules::{Rule, RuleSet, Target, MAX_KEY};
use crate::unwrap::{Decoder, Escapes, Mode, Out, Raw};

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
/// for each, and as many again for each decoder of those in base64.
pub(crate) const TARGETS: usize = 1024;
/// Needles, or lists of them, one condition needs together.
pub(crate) const TOGETHER: usize = 64;
/// How many times what a value holds is taken out of base64.
pub(crate) const LAYERS: usize = 2;
/// Bytes decoded at a time: a body put back comes in one piece.
const CHUNK: usize = 4096;
/// Of a value that comes in pieces smaller than this, so much waits to be decoded at once.
const WAIT: usize = 512;
/// A value of fewer characters holds no needle in base64.
const SHORT: usize = (NEEDLE_MIN * 4).div_ceil(3);

/// What a condition looks for: any needle of a `pm` is one thing found, each
/// needle of a `pm_all` is one of its own.
#[derive(Default)]
pub(crate) struct Wanted {
    /// and which bit it sets
    pub needles: Vec<(Vec<u8>, u32)>,
    /// the bits a match has
    pub all: u64,
    /// how often the value is taken out of base64 first
    pub layers: usize,
}

/// A target of a condition: where its needles must all be found in one value.
struct Slot {
    rule: usize,
    leg: usize,
    target: usize,
    all: u64,
    layers: usize,
}

struct Index {
    dfa: DFA,
    /// by pattern: the slots that look for it, and the bit it sets
    uses: Vec<Vec<(usize, u64)>>,
}

/// Every whole-body needle of a loaded file.
pub(crate) struct Search {
    slots: Vec<Slot>,
    /// by how often a value is taken out of base64
    raw: [Option<Index>; LAYERS + 1],
    parts: [Option<Index>; LAYERS + 1],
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
    /// on parts and on the raw bytes, by the layer
    used: [Vec<Used<'r>>; 2 * (LAYERS + 1)],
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
        let had = self.used.each_ref().map(Vec::len);
        let mut raised = Vec::new();
        for (_, w, ts) in rule.whole() {
            for raw in [false, true] {
                let on = ts.iter().filter(|t| t.parts() != raw).count();
                let of = 2 * w.layers + usize::from(raw);
                let used = &mut self.used[of];
                for (n, _) in w.needles.iter().filter(|_| on > 0) {
                    let (mut ends, mut most) = (on, 0);
                    for (i, (o, times, all)) in used.iter_mut().enumerate() {
                        if n.ends_with(o) {
                            ends += *times;
                        } else if o.ends_with(n) {
                            *all += on;
                            most = most.max(*all);
                            raised.push((of, i, on));
                        }
                    }
                    used.push((n, on, ends));
                    if ends.max(most) > ENDS {
                        for (of, i, on) in raised {
                            self.used[of][i].2 -= on;
                        }
                        for (used, had) in self.used.iter_mut().zip(had) {
                            used.truncate(had);
                        }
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
        let mut raw: [Vec<_>; LAYERS + 1] = Default::default();
        let mut parts: [Vec<_>; LAYERS + 1] = Default::default();
        for (r, rule) in set.rules.iter().enumerate() {
            for (l, w, targets) in rule.whole() {
                for (t, target) in targets.iter().enumerate() {
                    let on = if target.parts() { &mut parts } else { &mut raw };
                    on[w.layers].push((slots.len(), w));
                    slots.push(Slot {
                        rule: r,
                        leg: l,
                        target: t,
                        all: w.all,
                        layers: w.layers,
                    });
                }
            }
        }
        if slots.is_empty() {
            return Ok(None);
        }
        let mut search = Search {
            slots,
            raw: Default::default(),
            parts: Default::default(),
        };
        for l in 0..=LAYERS {
            search.raw[l] = index(&raw[l])?;
            search.parts[l] = index(&parts[l])?;
        }
        Ok(Some(search))
    }

    #[cfg(test)]
    fn memory(&self) -> usize {
        let all = self.raw.iter().chain(&self.parts).flatten();
        all.map(|i| i.dfa.memory_usage()).sum()
    }
}

/// The value being read.
#[derive(Default)]
struct Val {
    /// its number
    n: u64,
    file: bool,
    class: &'static str,
    key: Option<Vec<u8>>,
}

/// Where a text read stands in its layer's automaton.
struct State {
    sid: StateID,
    /// the last value a slot's condition had something of, and what; empty until one has
    seen: Vec<(u64, u64)>,
}

impl State {
    fn new(i: &Index) -> Option<State> {
        Some(State {
            sid: i.dfa.start_state(Anchored::No).ok()?,
            seen: Vec::new(),
        })
    }

    fn start(&mut self, i: &Index) {
        if let Ok(sid) = i.dfa.start_state(Anchored::No) {
            self.sid = sid;
        }
    }
}

/// What the decoders make, for the length of a call: a worker's, not a request's, which may
/// stay open for minutes.
#[derive(Default)]
struct Scratch {
    /// a raw body without JSON's escapes
    plain: Out,
    /// by decoder
    outs: Vec<Out>,
}

thread_local! {
    static SCRATCH: RefCell<Scratch> = RefCell::default();
}

/// A decoder of a value, and who reads on what it makes.
struct Decoded {
    decoder: Decoder,
    /// the layer below, or the value itself
    from: Option<usize>,
    layer: usize,
    state: Option<State>,
}

/// One text and what it holds: the raw bytes, or a reading of the parts.
struct Stream {
    val: Val,
    /// None where no rule reads the text as it is
    state: Option<State>,
    /// a decoder behind those that feed it
    decoded: Vec<Decoded>,
    /// of raw bytes that are JSON
    escapes: Option<Escapes>,
    /// of raw bytes whose type does not say so: whether they are is told by the first one
    sniff: bool,
    /// of a value that comes in small pieces, what the decoders have still to read
    waits: Out,
    /// the decoders have read of this value
    begun: bool,
}

impl Stream {
    /// None where no rule that is for this request reads it: `live` says so by the layer.
    fn new(
        by: &[Option<Index>; LAYERS + 1],
        live: [bool; LAYERS + 1],
        json: Option<bool>,
    ) -> Option<Stream> {
        let state = |l: usize| {
            let i = by[l].as_ref().filter(|_| live[l])?;
            State::new(i)
        };
        let deep = (0..=LAYERS).rev().find(|&l| live[l] && by[l].is_some())?;
        let mut decoded: Vec<Decoded> = Vec::new();
        for layer in 1..=deep {
            let below: Vec<(Option<usize>, Mode)> = match layer {
                1 => vec![(None, Mode::Run), (None, Mode::Php)],
                // a run is read on in runs; the value as PHP reads it both ways
                _ => (0..decoded.len())
                    .filter(|&d| decoded[d].layer == layer - 1)
                    .flat_map(|d| match decoded[d].decoder.mode() {
                        Mode::Run => vec![(Some(d), Mode::Run)],
                        Mode::Php => vec![(Some(d), Mode::Run), (Some(d), Mode::Php)],
                    })
                    .collect(),
            };
            for (from, mode) in below {
                decoded.push(Decoded {
                    decoder: Decoder::new(mode),
                    from,
                    layer,
                    state: state(layer),
                });
            }
        }
        Some(Stream {
            val: Val {
                n: 1,
                ..Val::default()
            },
            state: state(0),
            escapes: (json == Some(true)).then(Escapes::default),
            sniff: json == Some(false),
            decoded,
            waits: Out::default(),
            begun: false,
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
            let mut live = [false; LAYERS + 1];
            for s in search.slots.iter().filter(|s| on[s.rule]) {
                if set.rules[s.rule].target(s.leg, s.target).parts() != raw {
                    live[s.layers] = true;
                }
            }
            live
        };
        let n = search.slots.len();
        let json = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(b"content-type"))
            .any(|(_, v)| v.to_ascii_lowercase().windows(4).any(|w| w == b"json"));
        let raw = Stream::new(&search.raw, live(true), Some(json));
        let of = live(false);
        let parts = [(); 2].map(|()| Stream::new(&search.parts, of, None));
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
        if let Some(s) = &mut self.raw {
            let mut look = Look {
                set: self.set,
                search: self.search,
                on: &self.on,
                found: &mut self.found,
                inside: None,
            };
            look.text(&self.search.raw, s, at, bytes);
        }
    }

    /// A part or a field PHP registers begins (`cfm_body::Tap::Part`).
    pub fn part(&mut self, inside: bool, file: bool, name: &[u8], class: &'static str) {
        self.rest(inside);
        let Some(s) = &mut self.parts[usize::from(inside)] else {
            return;
        };
        if let (Some(i), Some(state)) = (&self.search.parts[0], &mut s.state) {
            state.start(i);
        }
        s.begun = false;
        s.val.n += 1;
        s.val.file = file;
        s.val.class = class;
        let key = s.val.key.get_or_insert_default();
        key.clear();
        key.extend_from_slice(&name[..name.len().min(MAX_KEY)]);
    }

    /// The next bytes of its value, the first at raw offset `at`
    /// (`cfm_body::Tap::Bytes`).
    pub fn bytes(&mut self, inside: bool, at: u64, bytes: &[u8]) {
        if let Some(s) = &mut self.parts[usize::from(inside)] {
            let mut look = Look {
                set: self.set,
                search: self.search,
                on: &self.on,
                found: &mut self.found,
                inside: Some(inside),
            };
            look.text(&self.search.parts, s, at, bytes);
        }
    }

    /// What the decoders have still to read of the value.
    fn rest(&mut self, inside: bool) {
        if let Some(s) = &mut self.parts[usize::from(inside)] {
            if s.begun || s.waits.bytes.len() >= SHORT {
                let mut look = Look {
                    set: self.set,
                    search: self.search,
                    on: &self.on,
                    found: &mut self.found,
                    inside: Some(inside),
                };
                look.waiting(&self.search.parts, s);
            }
            s.waits.clear();
        }
    }

    /// The body is over: before it is asked what was found.
    pub fn finish(&mut self) {
        self.rest(false);
        self.rest(true);
        if let Some(s) = &mut self.raw {
            let mut look = Look {
                set: self.set,
                search: self.search,
                on: &self.on,
                found: &mut self.found,
                inside: None,
            };
            look.waiting(&self.search.raw, s);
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

/// The search of one piece of a text.
struct Look<'a> {
    set: &'a RuleSet,
    search: &'a Search,
    on: &'a [bool],
    found: &'a mut [[Option<Found>; 2]],
    /// None for the raw bytes
    inside: Option<bool>,
}

impl Look<'_> {
    fn text(&mut self, by: &[Option<Index>], s: &mut Stream, at: u64, bytes: &[u8]) {
        if let (Some(i), Some(state)) = (&by[0], &mut s.state) {
            self.feed(i, &s.val, state, bytes, |k| at + k as u64 + 1);
        }
        if s.decoded.is_empty() {
            return;
        }
        if s.sniff {
            if let Some(b) = bytes.iter().find(|b| !b.is_ascii_whitespace()) {
                s.sniff = false;
                s.escapes = b"{[\"".contains(b).then(Escapes::default);
            }
        }
        // small pieces wait for each other: a field comes in one for each of its escapes
        if s.escapes.is_none() && bytes.len() < WAIT {
            s.waits.bytes.extend_from_slice(bytes);
            s.waits.ends.extend((1..=bytes.len() as u64).map(|k| at + k));
            if s.waits.bytes.len() >= WAIT {
                self.waiting(by, s);
            }
            return;
        }
        self.waiting(by, s);
        for (n, piece) in bytes.chunks(CHUNK).enumerate() {
            let at = at + (n * CHUNK) as u64;
            self.decode(by, s, piece, |k| at + k as u64 + 1);
        }
    }

    fn waiting(&mut self, by: &[Option<Index>], s: &mut Stream) {
        if s.waits.bytes.is_empty() {
            return;
        }
        let waits = std::mem::take(&mut s.waits);
        self.decode(by, s, &waits.bytes, |k| waits.ends[k]);
        s.waits = waits;
        s.waits.clear();
    }

    /// What the piece adds to each decoder's text, the ones below first.
    fn decode(
        &mut self,
        by: &[Option<Index>],
        s: &mut Stream,
        bytes: &[u8],
        end_of: impl Fn(usize) -> u64,
    ) {
        SCRATCH.with_borrow_mut(|x| self.decode_into(x, by, s, bytes, end_of));
    }

    fn decode_into(
        &mut self,
        Scratch { plain, outs }: &mut Scratch,
        by: &[Option<Index>],
        s: &mut Stream,
        bytes: &[u8],
        end_of: impl Fn(usize) -> u64,
    ) {
        if outs.len() < s.decoded.len() {
            outs.resize_with(s.decoded.len(), Out::default);
        }
        if !s.begun {
            s.begun = true;
            for (d, out) in s.decoded.iter_mut().zip(&mut *outs) {
                d.decoder.reset(out);
                // a photo is no value of base64; a file that is text may be
                let binary = s.val.file && !matches!(s.val.class, "text" | "php" | "ps" | "uu");
                if binary && d.decoder.mode() == Mode::Php && d.from.is_none() {
                    d.decoder.skip();
                }
                if let (Some(i), Some(state)) = (&by[d.layer], &mut d.state) {
                    state.start(i);
                }
            }
        }
        if let Some(escapes) = &mut s.escapes {
            plain.clear();
            for (k, &b) in bytes.iter().enumerate() {
                match escapes.read(b) {
                    Raw::Byte(b) => plain.put(b, end_of(k)),
                    Raw::Quote => plain.start(),
                    Raw::Nothing => {}
                }
            }
        }
        for n in 0..s.decoded.len() {
            let d = &mut s.decoded[n];
            let (below, out) = outs.split_at_mut(n);
            let out = &mut out[0];
            out.clear();
            let from = match (d.from, &s.escapes) {
                (Some(from), _) => Some(&below[from]),
                (None, Some(_)) => Some(&*plain),
                (None, None) => None,
            };
            match from {
                None => d
                    .decoder
                    .push(bytes, &end_of, out),
                Some(from) => {
                    let mut k = 0;
                    for (start, end) in from.pieces() {
                        if start {
                            d.decoder.reset(out);
                        }
                        let ends = &from.ends[k..end];
                        d.decoder.push(&from.bytes[k..end], |k| ends[k], out);
                        k = end;
                    }
                }
            }
            let (Some(i), Some(state)) = (&by[d.layer], &mut d.state) else {
                continue;
            };
            let mut k = 0;
            for (start, end) in out.pieces() {
                if start {
                    state.start(i);
                }
                let ends = &out.ends[k..end];
                self.feed(i, &s.val, state, &out.bytes[k..end], |n| ends[n]);
                k = end;
            }
        }
    }

    fn feed(
        &mut self,
        i: &Index,
        val: &Val,
        s: &mut State,
        bytes: &[u8],
        end_of: impl Fn(usize) -> u64,
    ) {
        let mut sid = s.sid;
        for (k, &b) in bytes.iter().enumerate() {
            sid = i.dfa.next_state(Anchored::No, sid, b);
            if !i.dfa.is_match(sid) {
                continue;
            }
            let end = end_of(k);
            let past = end > self.set.window;
            for m in 0..i.dfa.match_len(sid) {
                for &(slot, bit) in &i.uses[i.dfa.match_pattern(sid, m).as_usize()] {
                    let sl = &self.search.slots[slot];
                    let wanted = self.on[sl.rule]
                        && match self.set.rules[sl.rule].target(sl.leg, sl.target) {
                            Target::File(f) => val.file && f.of_class(val.class),
                            Target::Field => !val.file,
                            _ => true,
                        };
                    if !wanted {
                        continue;
                    }
                    if s.seen.is_empty() {
                        s.seen.resize(self.search.slots.len(), (0, 0));
                    }
                    let seen = &mut s.seen[slot];
                    if seen.0 != val.n {
                        *seen = (val.n, 0);
                    }
                    seen.1 |= bit;
                    if seen.1 != sl.all {
                        continue;
                    }
                    // the first in the body, in whatever order the readings are heard
                    let f = &mut self.found[slot][usize::from(past)];
                    let inside = self.inside == Some(true);
                    if f.as_ref().is_none_or(|f| (end, inside) < (f.end, f.inside)) {
                        *f = Some(Found {
                            end,
                            inside,
                            key: val.key.clone(),
                        });
                    }
                }
            }
        }
        s.sid = sid;
    }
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
