//! What a node sets for its WAF, outside of the judge (`cfm_waf::judge::Node` has the rules' modes, times and counts): whether it is on, how much of a request it reads, and
//! what follows from a hit. The names are CFM's, and the defaults those that CFM's `cfm_waf.lua` ships (`tests/settings.rs` holds them together).

use crate::body::Budgets;

/// The most of a body that is ever held for the WAF.
pub const BODY_MOST: u32 = 32_768;
/// So many header lines are read whatever a node says: nginx's own floor for the Lua, and more than any client sends where it says "all".
const LINES_LEAST: u32 = 100;
const LINES_ALL: u32 = 1000;

/// What becomes of a request with more header lines than are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TooMany {
    Logged,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    /// `enabled`: the node has a WAF
    pub enabled: bool,
    /// `wc_cart_crawl_redirect`: rule 530 sends a crawler on
    pub redirect: bool,
    /// `push_cooldown_sec`: for so long the daemon is told once of one client
    pub push_secs: u32,
    /// `max_header_lines`; 0: nobody minds how many there are
    lines: u32,
    /// `max_header_lines_mode`
    too_many: TooMany,
    /// `body_scan_budget_<type>`
    pub budgets: Budgets,
    /// `body_scan_wide`: how far the second look at a longer body goes; 0: there is none
    pub wide: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            redirect: true,
            push_secs: 60,
            lines: LINES_ALL,
            too_many: TooMany::Logged,
            budgets: Budgets { other: 2048, form: 8192, json: 32_768, xml: 16_384, multipart: 16_384 },
            wide: BODY_MOST,
        }
    }
}

impl Settings {
    /// One setting. False: it is none of these, or that is no value for it; nothing is changed then.
    pub fn set(&mut self, name: &str, value: &str) -> bool {
        fn put<T>(to: &mut T, value: Option<T>) -> bool {
            value.map(|v| *to = v).is_some()
        }
        let yes = || match value {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
        // (digits alone: `parse` takes a sign, too)
        let number = |from: u32, to: u32| value.parse::<u32>().ok().filter(|n| value.bytes().all(|c| c.is_ascii_digit()) && (from..=to).contains(n));
        match name {
            "enabled" => put(&mut self.enabled, yes()),
            "wc_cart_crawl_redirect" => put(&mut self.redirect, yes()),
            "push_cooldown_sec" => put(&mut self.push_secs, number(1, 86_400)),
            "max_header_lines" => put(&mut self.lines, number(0, 100_000)),
            "max_header_lines_mode" => put(
                &mut self.too_many,
                match value {
                    "logonly" => Some(TooMany::Logged),
                    "block" => Some(TooMany::Refused),
                    _ => None,
                },
            ),
            "body_scan_budget_other" => put(&mut self.budgets.other, number(1, BODY_MOST)),
            "body_scan_budget_urlencoded" => put(&mut self.budgets.form, number(1, BODY_MOST)),
            "body_scan_budget_json" => put(&mut self.budgets.json, number(1, BODY_MOST)),
            "body_scan_budget_xml" => put(&mut self.budgets.xml, number(1, BODY_MOST)),
            "body_scan_budget_multipart" => put(&mut self.budgets.multipart, number(1, BODY_MOST)),
            "body_scan_wide" => put(&mut self.wide, number(0, BODY_MOST)),
            _ => false,
        }
    }

    /// How many header lines are read.
    pub fn max_headers(&self) -> u32 {
        if self.lines == 0 { LINES_ALL } else { self.lines.max(LINES_LEAST) }
    }

    /// What becomes of a request with more of them; None: nothing.
    pub fn more_headers(&self) -> Option<TooMany> {
        (self.lines > 0).then_some(self.too_many)
    }

    /// Which of them are not the same, by name: for the log, next to what the Lua told a worker.
    pub fn differ(&self, o: &Settings) -> Vec<&'static str> {
        [
            ("enabled", self.enabled == o.enabled),
            ("wc_cart_crawl_redirect", self.redirect == o.redirect),
            ("push_cooldown_sec", self.push_secs == o.push_secs),
            ("max_header_lines", self.max_headers() == o.max_headers()),
            ("max_header_lines_mode", self.more_headers() == o.more_headers()),
            ("body_scan_budget", self.budgets == o.budgets),
            ("body_scan_wide", self.wide == o.wide),
        ]
        .into_iter()
        .filter(|(_, same)| !same)
        .map(|(name, _)| name)
        .collect()
    }
}
