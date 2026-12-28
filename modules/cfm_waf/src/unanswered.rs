//! The rule on what the others could not say (`"phase": "unanswered"`, engine 18).
//!
//! A rule that is not reported (`nr=`, [`crate::Answer::unread`]) is no miss. While CFM has a
//! detector of its own behind each, that one decides. Without it the request would pass, and
//! a sender can bring that about. So it is a hit of its own, with a mode like any other:
//!
//! - `BUDGET`: the request used up the work it may cost;
//! - `BODY`: its body can be read in more than one way, or not to the end of what a rule asks;
//! - `FAULT`: a rule on the request panicked (a bug here). One on a body that came through
//!   nginx ends the worker, and the request with it.
//!
//! Only for what the request brought about: not where cfm-edge did not read or keep the bytes
//! (`cfm_body` off), nor for a rule that is no longer run in this worker
//! ([`crate::request::FAULTS`]), which would be a hit on every request; CFM reports those.
//!
//! The hit names the rules. Whether one of them does anything here is CFM's to say: a node may
//! set another mode than the file's, a site may exclude a rule.

use crate::Hit;

/// By their strength. `disabled` is not one of them.
const MODES: [&str; 4] = ["logonly", "challenge_v2", "challenge_click", "block"];
const TAGS: [&str; 3] = ["BUDGET", "BODY", "FAULT"];

/// How strong the mode of each of [`TAGS`] is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Modes([usize; TAGS.len()]);

impl Modes {
    pub(crate) fn new(mode: Option<&str>, by_tag: &[(&str, &str)]) -> Result<Modes, String> {
        if let Some((t, _)) = by_tag.iter().find(|(t, _)| !TAGS.contains(t)) {
            return Err(format!("modes: {t}: phase unanswered says {}", TAGS.join(", ")));
        }
        Ok(Modes(TAGS.map(|t| {
            let own = by_tag.iter().find(|(k, _)| *k == t).map(|(_, m)| *m);
            MODES.iter().position(|m| Some(*m) == own.or(mode)).unwrap_or(0)
        })))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Unanswered {
    pub(crate) id: u32,
    pub(crate) modes: Modes,
}

/// The rules not reported on one request for what it is, by the reason.
#[derive(Debug, Default)]
pub(crate) struct Why {
    pub(crate) budget: Vec<u32>,
    pub(crate) body: Vec<u32>,
    pub(crate) fault: Vec<u32>,
}

impl Unanswered {
    /// Of several reasons the one with the strongest mode, so that a second one does not
    /// soften the first; with it the rules of all of them (as many as a value holds), and how
    /// many they are.
    pub(crate) fn hit(&self, why: &Why) -> Option<Hit> {
        let of = [&why.budget, &why.body, &why.fault];
        let first = (0..TAGS.len()).filter(|&i| !of[i].is_empty()).min_by_key(|&i| std::cmp::Reverse(self.modes.0[i]))?;
        let ids: Vec<String> = of.into_iter().flatten().map(u32::to_string).collect();
        let (mut n, mut len) = (0, 0);
        while n < ids.len() && len + ids[n].len() <= crate::rules::MAX_KEY {
            len += ids[n].len() + 1;
            n += 1;
        }
        Some(Hit {
            id: self.id,
            tag: TAGS[first].into(),
            target: "rules",
            // a `,` parts what stands in the line
            key: Some(ids[..n].join(".").into_bytes()),
            offset: ids.len(),
            past: false,
            value: ids[..n].join(",").into_bytes(),
            number: u32::try_from(ids.len()).unwrap_or(u32::MAX),
        })
    }
}
